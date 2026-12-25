// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-908 (T40.7, ADR-1202) — DNS cookies towards authoritative servers (RFC 7873): a
//! server that insists on them, one that knows none, and a reply with somebody else's cookie.

#![allow(clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use wrendns_proto::{EdnsOut, NameBuf, ResponseBuilder, add_option, opt, parse_query, rtype};
use wrendns_recursor::{Recursor, Settings};

const SERVER_COOKIE: [u8; 16] = [0xA5; 16];

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// BADCOOKIE with its cookie until a query carries it.
    Insists,
    /// Sends no cookie at all.
    Ignores,
    /// First a forged reply with another client's cookie and the address 6.6.6.6.
    Spoofed,
}

/// A root server that answers every A question itself; the cookies it was sent.
async fn server(last: u8, kind: Kind) -> (u16, Arc<Mutex<Vec<Vec<u8>>>>, Arc<AtomicU64>) {
    let s = UdpSocket::bind((Ipv4Addr::new(127, 0, 51, last), 0))
        .await
        .unwrap();
    let port = s.local_addr().unwrap().port();
    let (seen, bad) = (
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(AtomicU64::new(0)),
    );
    let (seen2, bad2) = (Arc::clone(&seen), Arc::clone(&bad));
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = s.recv_from(&mut buf).await {
            let q = parse_query(&buf[..n]).unwrap();
            let cookie = q.edns.and_then(|e| e.cookie()).unwrap_or_default().to_vec();
            seen2.lock().unwrap().push(cookie.clone());
            let reply = |rcode: u16, ip: [u8; 4], echo: &[u8]| {
                let mut out = [0u8; 512];
                let mut b = ResponseBuilder::new(&q, &mut out, rcode).unwrap();
                b.authoritative(true);
                if rcode == 0 {
                    b.answer_a(60, ip.into()).unwrap();
                }
                let mut len = b.finish(Some(EdnsOut::new(1232))).unwrap();
                if !echo.is_empty() {
                    len = add_option(&mut out, len, opt::COOKIE, echo).unwrap();
                }
                out[..len].to_vec()
            };
            let ours = [cookie.get(..8).unwrap_or_default(), &SERVER_COOKIE[..]].concat();
            let good = [192, 0, 2, 1];
            let out = match kind {
                Kind::Insists if cookie != ours => {
                    bad2.fetch_add(1, Ordering::SeqCst);
                    reply(23, good, &ours)
                }
                Kind::Insists => reply(0, good, &ours),
                Kind::Ignores => reply(0, good, &[]),
                Kind::Spoofed => {
                    let forged = reply(0, [6, 6, 6, 6], &[1; 24]);
                    s.send_to(&forged, from).await.unwrap();
                    reply(0, good, &ours)
                }
            };
            s.send_to(&out, from).await.unwrap();
        }
    });
    (port, seen, bad)
}

fn recursor(last: u8, port: u16, cookies: bool) -> Recursor {
    Recursor::new(Settings {
        roots: vec![IpAddr::from([127, 0, 51, last])],
        port,
        prime: false,
        cookies,
        server_timeout: Duration::from_millis(500),
        ..Settings::default()
    })
}

async fn lookup(r: &Recursor, name: &str) -> Option<Vec<u8>> {
    let n = NameBuf::from_presentation(name).unwrap();
    let a = r.resolve(n, rtype::A, false).await.ok()?;
    a.answer.first().map(|r| r.rdata.clone())
}

/// AC (3): a server that requires cookies resolves, and its cookie is used from then on; without
/// cookies it can't be asked.
#[tokio::test]
async fn dns_908_a_server_that_requires_cookies_resolves() {
    let (port, seen, bad) = server(1, Kind::Insists).await;
    let r = recursor(1, port, true);
    assert_eq!(lookup(&r, "a.example").await.unwrap(), [192, 0, 2, 1]);
    assert_eq!(bad.load(Ordering::SeqCst), 1);
    assert_eq!(lookup(&r, "b.example").await.unwrap(), [192, 0, 2, 1]);
    assert_eq!(bad.load(Ordering::SeqCst), 1, "the cookie was kept");
    let sent = seen.lock().unwrap().clone();
    assert_eq!(sent[0].len(), 8);
    assert!(
        sent[1..]
            .iter()
            .all(|c| c[..8] == sent[0][..] && c[8..] == SERVER_COOKIE)
    );
    assert!(
        lookup(&recursor(1, port, false), "a.example")
            .await
            .is_none()
    );
    // Another resolver has another cookie of its own.
    let other = recursor(1, port, true);
    lookup(&other, "a.example").await.unwrap();
    let last = seen.lock().unwrap().last().unwrap().clone();
    assert_ne!(last[..8], sent[0][..]);
}

/// A server that knows no cookies is asked as before, and no cookie is sent while it is off.
#[tokio::test]
async fn dns_908_a_server_without_cookies_still_resolves() {
    let (port, seen, _) = server(2, Kind::Ignores).await;
    assert!(
        lookup(&recursor(2, port, true), "a.example")
            .await
            .is_some()
    );
    seen.lock().unwrap().clear();
    assert!(
        lookup(&recursor(2, port, false), "a.example")
            .await
            .is_some()
    );
    assert!(seen.lock().unwrap().iter().all(Vec::is_empty));
}

/// A reply with a cookie that is not ours is dropped, and the real one is waited for. Without
/// cookies the forged reply is taken: that is what they are for.
#[tokio::test]
async fn dns_908_a_reply_with_another_cookie_is_dropped() {
    let (port, _, _) = server(3, Kind::Spoofed).await;
    assert_eq!(
        lookup(&recursor(3, port, true), "a.example").await.unwrap(),
        [192, 0, 2, 1]
    );
    assert_eq!(
        lookup(&recursor(3, port, false), "a.example")
            .await
            .unwrap(),
        [6, 6, 6, 6]
    );
}
