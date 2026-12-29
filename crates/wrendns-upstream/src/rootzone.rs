// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-909 (T40.8, ADR-1201) — keeps the local copy of the root zone: which servers it
//! comes from, when it is fetched, and whether it is genuine.
//!
//! A copy is used only when all of this holds: its DNSKEY set is signed by a root trust anchor
//! of this node, keys of that set signed its SOA and its ZONEMD record, and the ZONEMD digest
//! (RFC 8976) is that of the zone received. The digest covers every record, the unsigned glue
//! too. A digest alone proves nothing: whoever changes the zone can compute it again. Anything
//! else leaves the resolver asking the root servers as always.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

use hickory_net::proto::dnssec::{Algorithm, PublicKey as _, PublicKeyBuf, TrustAnchors};
use parking_lot::Mutex;
use wrendns_proto::rtype;
use wrendns_recursor::rootzone::{RootCopy, RootSlot, Stored, Transfer, ZONEMD, transfer};
use wrendns_recursor::{ROOT_HINTS_V4, ROOT_HINTS_V6, SourceAddr};

use crate::rfc5011::unix_now;

/// The root servers whose operators allow the transfer (RFC 8806 appendix A): b, c, d, f, g and
/// k, as positions in the root hints.
const OPEN_TO_TRANSFER: [usize; 6] = [1, 2, 3, 5, 6, 10];
/// The bounds on the zone's own refresh and retry times.
const REFRESH: std::ops::RangeInclusive<u64> = 900..=86_400;
const RETRY: std::ops::RangeInclusive<u64> = 300..=3600;
/// The retry while no copy was ever held (the root's own value).
const FIRST_RETRY: u64 = 900;
/// How long a usable copy may go without news from a server before health says so.
const QUIET: u64 = 86_400;
/// The most keys and signatures that are tried (a zone made to waste time is refused).
const MAX_TRIED: usize = 16;

/// The transfer servers, over IPv6 too when asked.
#[must_use]
pub fn servers(ipv6: bool) -> Vec<SocketAddr> {
    let v4 = OPEN_TO_TRANSFER
        .iter()
        .filter_map(|i| ROOT_HINTS_V4.get(*i))
        .map(|a| IpAddr::from(*a));
    let v6 = OPEN_TO_TRANSFER
        .iter()
        .filter(|_| ipv6)
        .filter_map(|i| ROOT_HINTS_V6.get(*i)?.parse::<IpAddr>().ok());
    v4.chain(v6).map(|ip| SocketAddr::new(ip, 53)).collect()
}

/// The algorithms a root signature may use (RFC 8624: SHA-1 and older ones are not trusted).
fn accepted(alg: u8) -> bool {
    matches!(alg, 8 | 10 | 13 | 14 | 15)
}

struct Key {
    alg: u8,
    key: PublicKeyBuf,
}

/// The zone keys of the DNSKEY set that are not revoked.
fn zone_keys(copy: &RootCopy) -> Vec<Key> {
    copy.rrset(&[0], rtype::DNSKEY)
        .filter_map(|r| match r.rdata {
            [f0, f1, 3, alg, public @ ..] if f0 & 0x01 != 0 && f1 & 0x80 == 0 && accepted(*alg) => {
                Some(Key {
                    alg: *alg,
                    key: PublicKeyBuf::new(public.to_vec(), Algorithm::from_u8(*alg)),
                })
            }
            _ => None,
        })
        .take(MAX_TRIED)
        .collect()
}

/// Whether one of `keys` signed the root's `RRset` of type `t` for a time that includes `now`;
/// the end of that signature (Unix seconds).
fn signed(copy: &RootCopy, t: u16, keys: &[&Key], now: u64) -> Option<u64> {
    #[allow(clippy::cast_possible_truncation)] // RRSIG times are the low 32 bits (RFC 4034)
    let now32 = now as u32;
    let mut best = None;
    for sig in copy.signatures(&[0], t).take(MAX_TRIED) {
        let r = sig.rdata;
        // Type, algorithm, labels (0 at the root), original TTL, expiration, inception, tag,
        // then the signer: the root itself.
        let Some((head, [0, signature @ ..])) = r.split_at_checked(18) else {
            continue;
        };
        if head[3] != 0 {
            continue;
        }
        let at = |i: usize| u32::from_be_bytes([head[i], head[i + 1], head[i + 2], head[i + 3]]);
        let left = at(8).wrapping_sub(now32);
        let age = now32.wrapping_sub(at(12));
        // RFC 1982: more than half the range away is on the other side.
        if left == 0 || left >= 0x8000_0000 || age >= 0x8000_0000 {
            continue;
        }
        let mut data = head.to_vec();
        data.push(0);
        for s in copy.rrset(&[0], t) {
            data.extend_from_slice(s.owner);
            data.extend_from_slice(&s.rtype.to_be_bytes());
            data.extend_from_slice(&1u16.to_be_bytes());
            data.extend_from_slice(&head[4..8]);
            data.extend_from_slice(&u16::try_from(s.rdata.len()).ok()?.to_be_bytes());
            data.extend_from_slice(s.rdata);
        }
        if keys
            .iter()
            .any(|k| k.alg == head[2] && k.key.verify(&data, signature).is_ok())
        {
            best = best.max(Some(now + u64::from(left)));
        }
    }
    best
}

/// RFC 8976 §3.3.1: what the SIMPLE scheme leaves out of the digest.
fn left_out(s: &Stored<'_>) -> bool {
    s.owner == [0] && (s.rtype == ZONEMD || s.covered() == Some(ZONEMD))
}

/// The SIMPLE scheme's digest: every record that counts, in canonical order.
fn digest_of(copy: &RootCopy, algorithm: &'static ring::digest::Algorithm) -> ring::digest::Digest {
    let mut c = ring::digest::Context::new(algorithm);
    for s in copy.records().filter(|s| !left_out(s)) {
        c.update(s.wire);
    }
    c.finish()
}

/// RFC 8976 §4: a ZONEMD record for this serial, of the SIMPLE scheme and with SHA-384 or
/// SHA-512, whose digest is the zone's.
fn digest_matches(copy: &RootCopy) -> Result<(), String> {
    use ring::digest::{SHA384, SHA512};
    let records: Vec<&[u8]> = copy.rrset(&[0], ZONEMD).map(|r| r.rdata).collect();
    if records.is_empty() {
        return Err("the zone has no ZONEMD record".into());
    }
    let mut known = false;
    for r in &records {
        let Some((head, digest)) = r.split_at_checked(6) else {
            continue;
        };
        let algorithm = match (head[4], head[5], digest.len()) {
            (1, 1, 48) => &SHA384,
            (1, 2, 64) => &SHA512,
            _ => continue,
        };
        // Two records of one scheme and algorithm: neither counts.
        let same = |o: &&&[u8]| o.get(4..6) == Some(&head[4..6]);
        if head[..4] != copy.serial.to_be_bytes() || records.iter().filter(same).count() != 1 {
            continue;
        }
        known = true;
        if digest_of(copy, algorithm).as_ref() == digest {
            return Ok(());
        }
    }
    Err(if known {
        "the ZONEMD digest is not that of the zone"
    } else {
        "the zone has no ZONEMD record this build can check"
    }
    .into())
}

/// Checks a copy against the root trust `anchors` at `now`; the end of the shortest signature it
/// rests on (Unix seconds).
///
/// # Errors
/// The copy is not proven genuine, and why.
pub fn verify(copy: &RootCopy, anchors: &TrustAnchors, now: u64) -> Result<u64, String> {
    let keys = zone_keys(copy);
    let trusted: Vec<&Key> = keys.iter().filter(|k| anchors.contains(&k.key)).collect();
    let all: Vec<&Key> = keys.iter().collect();
    let dnskey = signed(copy, rtype::DNSKEY, &trusted, now)
        .ok_or("no root trust anchor of this node signed the zone's keys")?;
    let soa =
        signed(copy, rtype::SOA, &all, now).ok_or("the SOA record's signature is not good")?;
    let zonemd =
        signed(copy, ZONEMD, &all, now).ok_or("the ZONEMD record's signature is not good")?;
    digest_matches(copy)?;
    Ok(dnskey.min(soa).min(zonemd))
}

#[derive(Debug, Default)]
struct State {
    enabled: bool,
    /// When a server is asked next (Unix seconds).
    next: u64,
    /// When a server last confirmed or gave the copy.
    confirmed: Option<u64>,
    /// Why the last round gave nothing.
    error: Option<String>,
}

/// The copy as shown (API, UI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// `loading` (not tried yet), `active`, `expired` or `unavailable`.
    pub state: &'static str,
    pub serial: Option<u32>,
    pub confirmed: Option<u64>,
    /// The end of the copy's life if no server confirms it.
    pub expires: Option<u64>,
    pub error: Option<String>,
    pub bytes: usize,
    pub answers: u64,
}

/// The local copy of the root zone of one process.
#[derive(Default)]
pub struct RootZone {
    slot: Arc<RootSlot>,
    state: Mutex<State>,
    /// The trust anchors the copy was last checked with.
    checked_with: Mutex<Option<Arc<TrustAnchors>>>,
    /// Which server a round begins with.
    turn: AtomicU64,
}

static SHARED: LazyLock<Arc<RootZone>> = LazyLock::new(Arc::default);

/// The copy every `recursive://` upstream with `local_root` uses: one per process, kept across
/// reloads.
#[must_use]
pub fn shared() -> &'static Arc<RootZone> {
    &SHARED
}

impl std::fmt::Debug for RootZone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RootZone").finish_non_exhaustive()
    }
}

impl RootZone {
    /// Where the resolver looks for the copy.
    #[must_use]
    pub fn slot(&self) -> &Arc<RootSlot> {
        &self.slot
    }

    /// Whether an upstream uses the copy. Off drops it and what is known of it.
    pub fn enable(&self, on: bool) {
        let mut s = self.state.lock();
        if on == s.enabled {
            return;
        }
        *s = State {
            enabled: on,
            ..State::default()
        };
        if !on {
            self.slot.clear();
            *self.checked_with.lock() = None;
        }
    }

    /// Whether a server is to be asked at `now`.
    #[must_use]
    pub fn due(&self, now: u64) -> bool {
        let s = self.state.lock();
        s.enabled && now >= s.next
    }

    /// Checks the held copy again when the trust anchors are others than those it was checked
    /// with: a copy signed by a key that was revoked since is dropped.
    pub fn follow_anchors(&self, anchors: &Arc<TrustAnchors>, now: u64) {
        let mut with = self.checked_with.lock();
        if with.as_ref().is_none_or(|w| Arc::ptr_eq(w, anchors)) {
            return;
        }
        if let Some((copy, _)) = self.slot.held()
            && let Err(e) = verify(&copy, anchors, now)
        {
            tracing::warn!(error = %e, "root zone copy: dropped after a trust anchor change");
            self.slot.clear();
            let mut s = self.state.lock();
            s.error = Some(e);
            s.next = now;
        }
        *with = Some(Arc::clone(anchors));
    }

    /// Asks `servers` one after the other until one confirms the copy or gives a newer one that
    /// passes [`verify`].
    ///
    /// # Errors
    /// No server did; the copy held before, if any, stays until it expires.
    pub async fn refresh(
        &self,
        servers: &[SocketAddr],
        source: Option<&dyn SourceAddr>,
        anchors: &Arc<TrustAnchors>,
    ) -> Result<(), String> {
        let mut error = "no server to ask".to_owned();
        #[allow(clippy::cast_possible_truncation)] // a position, taken modulo the length
        let first = self.turn.fetch_add(1, Ordering::Relaxed) as usize;
        for i in 0..servers.len() {
            let server = servers[(first + i) % servers.len()];
            match self.ask_server(server, source, anchors).await {
                Ok(()) => {
                    let mut s = self.state.lock();
                    // Turned off meanwhile: nothing is kept.
                    if !s.enabled {
                        self.slot.clear();
                        return Ok(());
                    }
                    let now = unix_now();
                    let every = self.slot.held().map_or(FIRST_RETRY, |(c, _)| {
                        u64::from(c.refresh).clamp(*REFRESH.start(), *REFRESH.end())
                    });
                    s.next = now + every + rand::random_range(0..=every / 10);
                    s.confirmed = Some(now);
                    s.error = None;
                    return Ok(());
                }
                Err(e) => {
                    tracing::debug!(%server, error = %e, "root zone copy: no luck");
                    error = format!("{}: {e}", server.ip());
                }
            }
        }
        let retry = self.slot.held().map_or(FIRST_RETRY, |(c, _)| {
            u64::from(c.retry).clamp(*RETRY.start(), *RETRY.end())
        });
        let mut s = self.state.lock();
        s.next = unix_now() + retry + rand::random_range(0..=retry / 10);
        s.error = Some(error.clone());
        Err(error)
    }

    async fn ask_server(
        &self,
        server: SocketAddr,
        source: Option<&dyn SourceAddr>,
        anchors: &Arc<TrustAnchors>,
    ) -> Result<(), String> {
        let held = self.slot.held();
        let serial = held.as_ref().map(|(c, _)| c.serial);
        match transfer(server, serial, source)
            .await
            .map_err(|e| e.to_string())?
        {
            // The answer to the SOA question isn't signed-checked: a false "same" can keep the
            // copy only as long as its own signatures last.
            Transfer::Unchanged => {
                let (copy, _) = held.ok_or("no copy to confirm")?;
                let until = verify(&copy, anchors, unix_now())?;
                self.slot.confirm(until);
                Ok(())
            }
            Transfer::Older => Err("the server has an older zone".into()),
            Transfer::New(copy) => {
                // The serial is checked again: this one is the zone's own, the first was a hint.
                if serial.is_some_and(|s| !wrendns_recursor::rootzone::serial_newer(copy.serial, s))
                {
                    return Err("the server sent an older zone".into());
                }
                let until = verify(&copy, anchors, unix_now())?;
                tracing::info!(
                    serial = copy.serial,
                    bytes = copy.bytes(),
                    "root zone copy: verified and in use"
                );
                self.slot.install(copy, until);
                *self.checked_with.lock() = Some(Arc::clone(anchors));
                Ok(())
            }
        }
    }

    /// The copy as shown; `None` while no upstream uses it.
    #[must_use]
    pub fn status(&self) -> Option<Status> {
        let s = self.state.lock();
        if !s.enabled {
            return None;
        }
        let held = self.slot.held();
        Some(Status {
            state: match (&held, self.slot.usable(), &s.error) {
                (_, Some(_), _) => "active",
                (Some(_), None, _) => "expired",
                (None, None, Some(_)) => "unavailable",
                (None, None, None) => "loading",
            },
            serial: held.as_ref().map(|(c, _)| c.serial),
            confirmed: s.confirmed,
            expires: held.as_ref().map(|(_, until)| *until),
            error: s.error.clone(),
            bytes: held.as_ref().map_or(0, |(c, _)| c.bytes()),
            answers: self.slot.answers(),
        })
    }

    /// The health reasons, `(code, text)`: no usable copy, or one that no server has confirmed
    /// for a day.
    #[must_use]
    pub fn reasons(&self, now: u64) -> Vec<(&'static str, String)> {
        let Some(s) = self.status() else {
            return Vec::new();
        };
        let why = s.error.unwrap_or_else(|| "not fetched yet".into());
        match s.state {
            "expired" | "unavailable" => vec![(
                "root_copy_unavailable",
                format!(
                    "the local copy of the root zone is {} ({why}); the root servers are asked as usual, so DNS is unaffected",
                    if s.state == "expired" {
                        "too old to use"
                    } else {
                        "not available"
                    }
                ),
            )],
            "active" if s.confirmed.is_some_and(|c| now > c.saturating_add(QUIET)) => vec![(
                "root_copy_not_refreshed",
                format!(
                    "the local copy of the root zone could not be refreshed for more than a day ({why}); it is used until it expires, then the root servers are asked as usual"
                ),
            )],
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use wrendns_proto::NameBuf;
    use wrendns_recursor::msg::Rr;
    use wrendns_recursor::rootzone::Builder;

    /// REQ: DNS-909 — the digest of RFC 8976's own example zone (appendix A.1), given out of
    /// order, with a duplicate and in mixed case.
    #[test]
    fn dns_909_the_digest_is_the_rfcs() {
        let n = |s: &str| NameBuf::from_presentation(s).unwrap();
        let mut soa = [n("ns1.example").as_wire(), n("admin.example").as_wire()].concat();
        for v in [2_018_031_900u32, 1800, 900, 604_800, 86_400] {
            soa.extend(v.to_be_bytes());
        }
        let v6: std::net::Ipv6Addr = "2001:db8::63".parse().unwrap();
        let mut b = Builder::default();
        for (name, t, ttl, rdata) in [
            ("ns2.example", rtype::AAAA, 3600, v6.octets().to_vec()),
            ("ns1.example", rtype::A, 3600, vec![203, 0, 113, 63]),
            (
                "EXAMPLE",
                rtype::NS,
                86_400,
                n("NS2.example").as_wire().to_vec(),
            ),
            (
                "example",
                rtype::NS,
                86_400,
                n("ns1.example").as_wire().to_vec(),
            ),
            (
                "example",
                rtype::NS,
                86_400,
                n("ns2.example").as_wire().to_vec(),
            ),
            ("example", rtype::SOA, 86_400, soa),
        ] {
            b.push(&Rr {
                name: n(name),
                rtype: t,
                class: 1,
                ttl,
                rdata,
            })
            .unwrap();
        }
        let copy = b.finish_at(&n("example")).unwrap();
        let want = "c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9\
                    a9713b3c9ae5cc27777f98b8e730044c";
        let want: Vec<u8> = (0..want.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&want[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(digest_of(&copy, &ring::digest::SHA384).as_ref(), want);
    }

    /// REQ: DNS-909 — the servers asked are root servers, over IPv6 only when the upstream is.
    #[test]
    fn dns_909_transfer_servers() {
        assert_eq!(servers(false).len(), 6);
        assert!(servers(false).iter().all(|s| s.is_ipv4() && s.port() == 53));
        assert_eq!(servers(true).iter().filter(|s| s.is_ipv6()).count(), 6);
    }
}
