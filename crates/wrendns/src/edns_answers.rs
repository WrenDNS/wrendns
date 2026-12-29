// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-908 (T40.7, ADR-1202) — the EDNS options an answer carries for the client that asked
//! for them: a server cookie (RFC 7873, RFC 9018) over UDP and TCP, the idle timeout (RFC 7828)
//! over TCP and DoT, and padding (RFC 7830, RFC 8467) over DoT, DoH, DoH3 and DoQ.
//!
//! Applied where answers leave the pipeline, once each, after the event is recorded. All three
//! are off by default: a query then pays one relaxed load.

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use arc_swap::ArcSwap;
use wrendns_net::{RequestMeta, Transport};
use wrendns_proto::consts::opt;
use wrendns_proto::cookie::{CLIENT_LEN, Cookie, Secrets};
use wrendns_proto::{
    add_option, add_padding, error_from_raw, parse_query, rcode, truncate_for_udp, udp_limit,
};

const COOKIES: u8 = 1;
const PADDING: u8 = 2;
const KEEPALIVE: u8 = 4;
/// RFC 8467 §4.1: the block a response is padded to.
const RESPONSE_BLOCK: usize = 468;
/// The most `apply` adds: a cookie, the timeout, and padding up to the next block.
pub(crate) const ROOM: usize = 28 + 6 + 4 + RESPONSE_BLOCK;

/// The secret in use is the cluster's.
const SHARED: u64 = u64::MAX;

/// Which options are on, and the cookie secrets.
#[derive(Debug)]
pub(crate) struct EdnsAnswers {
    on: AtomicU8,
    secrets: ArcSwap<Secrets>,
    /// When this node made the secret in use itself (Unix seconds): 0 for the one made at start
    /// until the first pass, [`SHARED`] while it is the cluster's.
    own_since: AtomicU64,
}

impl Default for EdnsAnswers {
    fn default() -> Self {
        Self {
            on: AtomicU8::new(0),
            secrets: ArcSwap::from_pointee(Secrets::new(rand::random(), None)),
            own_since: AtomicU64::new(0),
        }
    }
}

impl EdnsAnswers {
    pub(crate) fn set(&self, cookies: bool, padding: bool, keepalive: bool) {
        let bit = |on: bool, b: u8| if on { b } else { 0 };
        self.on.store(
            bit(cookies, COOKIES) | bit(padding, PADDING) | bit(keepalive, KEEPALIVE),
            Ordering::Relaxed,
        );
    }

    /// Whether any option is on (the one test of a query while none is).
    #[inline]
    pub(crate) fn any(&self) -> bool {
        self.on.load(Ordering::Relaxed) != 0
    }

    /// Whether cookies are on.
    pub(crate) fn cookies(&self) -> bool {
        self.on.load(Ordering::Relaxed) & COOKIES != 0
    }

    /// A new cookie secret of this node's own; the one before it is accepted until the next.
    pub(crate) fn rotate(&self) {
        let next = self.secrets.load().rotated(rand::random());
        self.secrets.store(std::sync::Arc::new(next));
    }

    #[cfg(test)]
    pub(crate) fn secrets(&self) -> Secrets {
        **self.secrets.load()
    }

    /// REQ: DNS-908 (ADR-1204) — takes the cluster's secrets.
    pub(crate) fn share(&self, current: [u8; 16], previous: [u8; 16]) {
        self.own_since.store(SHARED, Ordering::Relaxed);
        let now = self.secrets.load();
        let next = now.shared(current, previous);
        if next != **now {
            self.secrets.store(std::sync::Arc::new(next));
        }
    }

    /// REQ: DNS-908 — there is no shared secret: a new one of this node's own when the one in use
    /// was the cluster's, or is `period` seconds old.
    pub(crate) fn keep_own(&self, now: u64, period: u64) {
        match self.own_since.load(Ordering::Relaxed) {
            // The one made at start.
            0 => {}
            SHARED => self.rotate(),
            since if now.saturating_sub(since) >= period => self.rotate(),
            _ => return,
        }
        self.own_since.store(now, Ordering::Relaxed);
    }

    /// Adds what `req` asked for to its answer in `out[..len]`; the new length.
    ///
    /// A server cookie that isn't good (another node's, an old one, a forged one) changes
    /// nothing but that a fresh one is given: no query is refused for it (no BADCOOKIE).
    pub(crate) fn apply(
        &self,
        req: &[u8],
        meta: &RequestMeta,
        out: &mut [u8],
        len: usize,
        our_payload: u16,
        now: u32,
    ) -> usize {
        let on = self.on.load(Ordering::Relaxed);
        let Some(e) = parse_query(req).ok().and_then(|q| q.edns) else {
            return len;
        };
        let (udp, tcp, sealed) = match meta.transport {
            Transport::Udp => (true, false, false),
            Transport::Tcp => (false, true, false),
            Transport::Dot => (false, true, true),
            Transport::Doh | Transport::Doq => (false, false, true),
        };
        let mut len = len;
        if on & COOKIES != 0
            && !sealed
            && let Some(value) = e.cookie()
        {
            let secrets = self.secrets.load();
            let ip = meta.peer.ip();
            match (
                secrets.check(value, ip, now),
                value.first_chunk::<CLIENT_LEN>(),
            ) {
                (Cookie::Malformed, _) | (_, None) => {
                    return error_from_raw(req, rcode::FORMERR, out).unwrap_or(len);
                }
                (_, Some(client)) => {
                    let c = secrets.make(*client, ip, now);
                    len = add_option(out, len, opt::COOKIE, &c).unwrap_or(len);
                }
            }
        }
        if on & KEEPALIVE != 0 && tcp && e.option(opt::KEEPALIVE).is_some() {
            // In units of 100 ms.
            let units = u16::try_from(wrendns_net::IDLE_TIMEOUT.as_millis() / 100);
            let units = units.unwrap_or(u16::MAX).to_be_bytes();
            len = add_option(out, len, opt::KEEPALIVE, &units).unwrap_or(len);
        }
        if on & PADDING != 0 && sealed && e.option(opt::PADDING).is_some() {
            len = add_padding(out, len, RESPONSE_BLOCK).unwrap_or(len);
        }
        if udp {
            len = truncate_for_udp(out, len, udp_limit(Some(&e), our_payload));
        }
        len
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use wrendns_proto::{EdnsOut, NameBuf, ResponseBuilder, build_query, rtype, summarize};

    const NOW: u32 = 1_800_000_000;

    /// A query with one EDNS option.
    fn query(code: u16, value: &[u8]) -> Vec<u8> {
        let mut b = [0u8; 512];
        let n = NameBuf::from_presentation("example.com").unwrap();
        let len = build_query(&mut b, 7, &n, rtype::A, 1, true, Some(EdnsOut::new(1232))).unwrap();
        let len = add_option(&mut b, len, code, value).unwrap();
        b[..len].to_vec()
    }

    fn meta(transport: Transport) -> RequestMeta {
        RequestMeta {
            peer: "192.0.2.7:5353".parse().unwrap(),
            local: None,
            transport,
            client_id: None,
            gated: false,
        }
    }

    /// The answer with `records` addresses to `req`, after `apply`.
    fn answer(e: &EdnsAnswers, req: &[u8], t: Transport, records: u8) -> Vec<u8> {
        let q = parse_query(req).unwrap();
        let mut out = vec![0u8; 8192];
        let mut b = ResponseBuilder::new(&q, &mut out, 0).unwrap();
        for i in 0..records {
            b.answer_a(60, std::net::Ipv4Addr::new(198, 51, 100, i))
                .unwrap();
        }
        let len = b.finish(Some(EdnsOut::new(1232))).unwrap();
        let len = e.apply(req, &meta(t), &mut out, len, 1232, NOW);
        out.truncate(len);
        assert!(summarize(&out).is_ok());
        out
    }

    fn option(resp: &[u8], code: u16) -> Option<Vec<u8>> {
        let r = wrendns_proto::records(resp)
            .unwrap()
            .flatten()
            .find(wrendns_proto::Record::is_opt)?;
        let mut left = r.rdata(resp);
        while let [a, b, c, d, tail @ ..] = left {
            let n = usize::from(u16::from_be_bytes([*c, *d]));
            if u16::from_be_bytes([*a, *b]) == code {
                return Some(tail[..n].to_vec());
            }
            left = &tail[n..];
        }
        None
    }

    fn on(cookies: bool, padding: bool, keepalive: bool) -> EdnsAnswers {
        let e = EdnsAnswers::default();
        e.set(cookies, padding, keepalive);
        e
    }

    /// REQ: DNS-908 — AC (1): a client cookie gets a server cookie that is then good; a wrong one
    /// gets a fresh one with the answer, never a refusal; a malformed one is FORMERR.
    #[test]
    fn dns_908_a_client_cookie_gets_a_server_cookie() {
        let e = on(true, false, false);
        let ip = meta(Transport::Udp).peer.ip();
        let first = answer(&e, &query(opt::COOKIE, &[9; 8]), Transport::Udp, 1);
        let c = option(&first, opt::COOKIE).unwrap();
        assert_eq!((c.len(), &c[..8]), (24, &[9u8; 8][..]));
        assert_eq!(e.secrets.load().check(&c, ip, NOW), Cookie::Valid);
        // Another node's cookie.
        let other = on(true, false, false);
        let r = answer(&other, &query(opt::COOKIE, &c), Transport::Tcp, 1);
        let fresh = option(&r, opt::COOKIE).unwrap();
        assert_ne!(fresh, c);
        assert_eq!(other.secrets.load().check(&fresh, ip, NOW), Cookie::Valid);
        assert_eq!(r[3] & 0xF, 0, "answered, not refused");
        let r = answer(&e, &query(opt::COOKIE, &[9; 5]), Transport::Udp, 1);
        assert_eq!(u16::from(r[3] & 0xF), rcode::FORMERR);
        // Not asked for, not on, or on a sealed transport: none.
        assert!(
            option(
                &answer(&e, &query(opt::PADDING, &[]), Transport::Udp, 1),
                opt::COOKIE
            )
            .is_none()
        );
        assert!(
            option(
                &answer(&e, &query(opt::COOKIE, &[9; 8]), Transport::Dot, 1),
                opt::COOKIE
            )
            .is_none()
        );
        let off = on(false, true, true);
        assert!(
            option(
                &answer(&off, &query(opt::COOKIE, &[9; 8]), Transport::Udp, 1),
                opt::COOKIE
            )
            .is_none()
        );
    }

    /// REQ: DNS-908 — after a rotation the secret before is still accepted, until the next one.
    #[test]
    fn dns_908_a_rotation_keeps_one_secret() {
        let e = on(true, false, false);
        let ip = meta(Transport::Udp).peer.ip();
        let c = e.secrets.load().make([1; 8], ip, NOW);
        e.rotate();
        assert_eq!(e.secrets.load().check(&c, ip, NOW), Cookie::Valid);
        e.rotate();
        assert_eq!(e.secrets.load().check(&c, ip, NOW), Cookie::Invalid);
    }

    /// REQ: DNS-908 — a cookie never makes a UDP answer larger than the client takes.
    #[test]
    fn dns_908_a_cookie_keeps_the_udp_limit() {
        let e = on(true, false, false);
        // 74 records are 1,224 bytes: they fit without the cookie and not with it.
        let r = answer(&e, &query(opt::COOKIE, &[9; 8]), Transport::Udp, 74);
        assert!(r.len() <= 1232 && r[2] & 2 != 0, "{}", r.len());
        assert!(option(&r, opt::COOKIE).is_some());
    }

    /// REQ: DNS-908 — an answer that a cookie would take past the 65,535 bytes of a TCP frame goes
    /// out without it, instead of not at all.
    #[test]
    fn dns_908_a_cookie_keeps_the_tcp_limit() {
        let e = on(true, false, false);
        let req = query(opt::COOKIE, &[9; 8]);
        let q = parse_query(&req).unwrap();
        let mut out = vec![0u8; 70_000];
        let mut b = ResponseBuilder::new(&q, &mut out, 0).unwrap();
        for i in 0..4_093u32 {
            b.answer_a(60, std::net::Ipv4Addr::from(i)).unwrap();
        }
        let len = b.finish(Some(EdnsOut::new(1232))).unwrap();
        assert!((65_508..=65_535).contains(&len), "{len}");
        let n = e.apply(&req, &meta(Transport::Tcp), &mut out, len, 1232, NOW);
        assert_eq!(n, len);
        assert!(option(&out[..n], opt::COOKIE).is_none());
    }

    /// REQ: DNS-908 — AC (4): answers to a client that pads are multiples of 468 bytes on
    /// encrypted transports, and only there.
    #[test]
    fn dns_908_answers_are_padded_to_the_block() {
        let e = on(false, true, false);
        let req = query(opt::PADDING, &[0; 20]);
        for t in [Transport::Dot, Transport::Doh, Transport::Doq] {
            for n in [0, 1, 25, 26, 27, 60, 200] {
                let r = answer(&e, &req, t, n);
                assert_eq!(r.len() % 468, 0, "{t:?} {n}");
                assert!(option(&r, opt::PADDING).unwrap().iter().all(|b| *b == 0));
            }
        }
        for t in [Transport::Udp, Transport::Tcp] {
            assert!(option(&answer(&e, &req, t, 1), opt::PADDING).is_none());
        }
        let plain = query(opt::NSID, &[]);
        assert!(option(&answer(&e, &plain, Transport::Dot, 1), opt::PADDING).is_none());
    }

    /// REQ: DNS-908 — the idle timeout, in 100 ms units, over TCP and DoT to a client that asks.
    #[test]
    fn dns_908_keepalive_tells_the_idle_timeout() {
        let e = on(false, false, true);
        let req = query(opt::KEEPALIVE, &[]);
        for t in [Transport::Tcp, Transport::Dot] {
            assert_eq!(
                option(&answer(&e, &req, t, 1), opt::KEEPALIVE).unwrap(),
                [0, 100]
            );
        }
        for t in [Transport::Udp, Transport::Doh, Transport::Doq] {
            assert!(option(&answer(&e, &req, t, 1), opt::KEEPALIVE).is_none());
        }
    }
}
