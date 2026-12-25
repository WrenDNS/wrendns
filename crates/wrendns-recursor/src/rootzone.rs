// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-909 (T40.8, ADR-1201) — a local copy of the root zone (RFC 8806): the transfer, the
//! copy in RFC 4034 canonical order, and what a root server would answer from it.
//!
//! This module does not decide whether a copy is genuine. `wrendns-upstream` checks the ZONEMD
//! digest and the signatures and only then puts the copy into a [`RootSlot`]; the resolver reads
//! nothing but the slot.

use std::cmp::Ordering as Cmp;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wrendns_proto::{Header, NameBuf, build_query, class, rcode, read_name, rtype};

use crate::msg::{self, Outcome, Rr};
use crate::{SourceAddr, net, suffix};

/// The ZONEMD record type (RFC 8976).
pub const ZONEMD: u16 = 63;
/// The most a copy may take in memory (the root zone is about 2 MiB). A transfer over it stops.
const MAX_BYTES: usize = 16 * 1024 * 1024;
/// The most records a copy may have (the root zone has about 25,000).
const MAX_RECORDS: usize = 250_000;
/// The most one transfer may send.
const MAX_WIRE: usize = 32 * 1024 * 1024;
/// The longest wait for a connection or for the next message of a transfer.
const STEP_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest one transfer may take.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);
/// The fixed bytes between a record's owner name and its RDATA.
const FIXED: usize = 10;

/// Why a server gave no copy.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransferError {
    #[error("no answer in time")]
    Timeout,
    #[error("the connection failed")]
    Io,
    #[error("the server refused the transfer (rcode {0})")]
    Refused(u16),
    #[error("the transfer is not usable: {0}")]
    Bad(&'static str),
}

/// What a server had.
#[derive(Debug)]
pub enum Transfer {
    /// The serial already held.
    Unchanged,
    /// A serial older than the one held.
    Older,
    /// A whole zone, not yet verified.
    New(RootCopy),
}

/// One stored record, read in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stored<'a> {
    /// The whole record in canonical wire form.
    pub wire: &'a [u8],
    pub owner: &'a [u8],
    pub rtype: u16,
    pub ttl: u32,
    pub rdata: &'a [u8],
}

impl Stored<'_> {
    /// The type an RRSIG covers.
    #[must_use]
    pub fn covered(&self) -> Option<u16> {
        match (self.rtype, self.rdata) {
            (rtype::RRSIG, [a, b, ..]) => Some(u16::from_be_bytes([*a, *b])),
            _ => None,
        }
    }

    fn rr(&self, ttl_max: u32) -> Option<Rr> {
        let mut name = NameBuf::default();
        read_name(self.owner, 0, &mut name).ok()?;
        Some(Rr {
            name,
            rtype: self.rtype,
            class: class::IN,
            ttl: self.ttl.min(ttl_max),
            rdata: self.rdata.to_vec(),
        })
    }
}

/// The length of the uncompressed name at the start of `wire`.
fn name_len(wire: &[u8]) -> Option<usize> {
    let mut pos = 0;
    loop {
        match usize::from(*wire.get(pos)?) {
            0 => return Some(pos + 1),
            n if n < 64 => pos += 1 + n,
            _ => return None,
        }
    }
}

/// The record that starts at `wire[0]`.
fn stored(wire: &[u8]) -> Option<Stored<'_>> {
    let n = name_len(wire)?;
    let f = wire.get(n..n + FIXED)?;
    let end = n + FIXED + usize::from(u16::from_be_bytes([f[8], f[9]]));
    Some(Stored {
        wire: wire.get(..end)?,
        owner: &wire[..n],
        rtype: u16::from_be_bytes([f[0], f[1]]),
        ttl: u32::from_be_bytes([f[4], f[5], f[6], f[7]]),
        rdata: wire.get(n + FIXED..end)?,
    })
}

/// RFC 4034 §6.1 canonical order of two lowercase, uncompressed names: label by label from the
/// root, a missing label first.
fn name_cmp(a: &[u8], b: &[u8]) -> Cmp {
    fn starts(n: &[u8], out: &mut [u8; 128]) -> usize {
        let (mut pos, mut count) = (0usize, 0usize);
        while let Some(&l) = n.get(pos) {
            if l == 0 || count == out.len() {
                break;
            }
            out[count] = u8::try_from(pos).unwrap_or(u8::MAX);
            count += 1;
            pos += 1 + usize::from(l);
        }
        count
    }
    fn label(n: &[u8], at: u8) -> &[u8] {
        let at = usize::from(at);
        let len = n.get(at).copied().map_or(0, usize::from);
        n.get(at + 1..at + 1 + len).unwrap_or_default()
    }
    let (mut sa, mut sb) = ([0u8; 128], [0u8; 128]);
    let (na, nb) = (starts(a, &mut sa), starts(b, &mut sb));
    for i in 1..=na.min(nb) {
        let c = label(a, sa[na - i]).cmp(label(b, sb[nb - i]));
        if c != Cmp::Equal {
            return c;
        }
    }
    na.cmp(&nb)
}

/// Types whose RDATA holds names this module does not expand. The root has none of them; a zone
/// with one can't be put into canonical form here, so it is refused.
fn has_other_names(t: u16) -> bool {
    matches!(
        t,
        3 | 4 | 7..=9 | 14 | 17 | 18 | 21 | 24 | 26 | 30 | 35 | 36 | 38
    )
}

/// Collects the records of a zone, then sorts them into a [`RootCopy`].
#[derive(Debug, Default)]
pub struct Builder {
    raw: Vec<u8>,
    at: Vec<u32>,
}

impl Builder {
    /// Adds one record (names lowercase and uncompressed, as [`msg::parse`] leaves them).
    ///
    /// # Errors
    /// The zone is too large, or the record can't be in a root zone copy.
    pub fn push(&mut self, r: &Rr) -> Result<(), &'static str> {
        if r.class != class::IN {
            return Err("a record of another class");
        }
        if has_other_names(r.rtype) {
            return Err("a record type the root zone does not have");
        }
        let len = u16::try_from(r.rdata.len()).map_err(|_| "a record is too long")?;
        if self.at.len() >= MAX_RECORDS
            || self.raw.len() + r.name.wire_len() + FIXED + r.rdata.len() > MAX_BYTES
        {
            return Err("the zone is too large");
        }
        self.at
            .push(u32::try_from(self.raw.len()).map_err(|_| "the zone is too large")?);
        self.raw.extend_from_slice(r.name.as_wire());
        self.raw.extend_from_slice(&r.rtype.to_be_bytes());
        self.raw.extend_from_slice(&r.class.to_be_bytes());
        self.raw.extend_from_slice(&r.ttl.to_be_bytes());
        self.raw.extend_from_slice(&len.to_be_bytes());
        self.raw.extend_from_slice(&r.rdata);
        Ok(())
    }

    /// Sorts the records and drops duplicates (RFC 8976 §3.3.1).
    ///
    /// # Errors
    /// The zone has no SOA at the root, or more than one.
    pub fn finish(self) -> Result<RootCopy, &'static str> {
        self.finish_at(&NameBuf::default())
    }

    /// [`Builder::finish`] for a zone at `apex` (the digest's published test vectors).
    #[doc(hidden)]
    pub fn finish_at(mut self, apex: &NameBuf) -> Result<RootCopy, &'static str> {
        const BROKEN: &str = "a record can't be read back";
        let raw = &self.raw;
        let read = |at: u32| raw.get(at as usize..).and_then(stored);
        if self.at.iter().any(|a| read(*a).is_none()) {
            return Err(BROKEN);
        }
        let order = |a: u32, b: u32| match (read(a), read(b)) {
            (Some(x), Some(y)) => name_cmp(x.owner, y.owner)
                .then(x.rtype.cmp(&y.rtype))
                .then(x.rdata.cmp(y.rdata)),
            _ => Cmp::Equal,
        };
        self.at.sort_by(|a, b| order(*a, *b));
        self.at.dedup_by(|a, b| order(*a, *b) == Cmp::Equal);
        let mut data = Vec::with_capacity(raw.len());
        let mut owners: Vec<u32> = Vec::new();
        let mut last: &[u8] = &[];
        for at in &self.at {
            let s = read(*at).ok_or(BROKEN)?;
            if s.owner != last {
                owners.push(u32::try_from(data.len()).map_err(|_| BROKEN)?);
                last = s.owner;
            }
            data.extend_from_slice(s.wire);
        }
        owners.shrink_to_fit();
        let mut copy = RootCopy {
            data,
            owners,
            serial: 0,
            refresh: 0,
            retry: 0,
            expire: 0,
            minimum: 0,
        };
        let mut soas = copy.rrset(apex.as_wire(), rtype::SOA);
        let (Some(soa), None) = (soas.next(), soas.next()) else {
            return Err("the zone does not have exactly one SOA record");
        };
        let mut n = [0u32; 5];
        let tail = soa
            .rdata
            .len()
            .checked_sub(20)
            .and_then(|p| soa.rdata.get(p..))
            .ok_or("the SOA record is malformed")?;
        for (v, b) in n.iter_mut().zip(tail.as_chunks::<4>().0) {
            *v = u32::from_be_bytes(*b);
        }
        drop(soas);
        [
            copy.serial,
            copy.refresh,
            copy.retry,
            copy.expire,
            copy.minimum,
        ] = n;
        Ok(copy)
    }
}

/// A whole root zone: its records one after the other in canonical order, and where each owner
/// name starts.
#[derive(Debug)]
pub struct RootCopy {
    data: Vec<u8>,
    owners: Vec<u32>,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    minimum: u32,
}

impl RootCopy {
    /// The memory the copy takes.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.data.capacity() + self.owners.capacity() * size_of::<u32>()
    }

    /// Every record, in canonical order.
    pub fn records(&self) -> impl Iterator<Item = Stored<'_>> {
        Self::walk(&self.data)
    }

    fn walk(mut rest: &[u8]) -> impl Iterator<Item = Stored<'_>> {
        std::iter::from_fn(move || {
            let s = stored(rest)?;
            rest = &rest[s.wire.len()..];
            Some(s)
        })
    }

    fn owner(&self, i: usize) -> &[u8] {
        let at = self.owners.get(i).map_or(self.data.len(), |a| *a as usize);
        let wire = self.data.get(at..).unwrap_or_default();
        &wire[..name_len(wire).unwrap_or(0)]
    }

    /// The records of the `i`th owner.
    fn at(&self, i: usize) -> impl Iterator<Item = Stored<'_>> {
        let end = |i: usize| self.owners.get(i).map_or(self.data.len(), |a| *a as usize);
        Self::walk(self.data.get(end(i)..end(i + 1)).unwrap_or_default())
    }

    /// Where `owner` is, or where it would be.
    fn find(&self, owner: &[u8]) -> Result<usize, usize> {
        self.owners.binary_search_by(|a| {
            let wire = self.data.get(*a as usize..).unwrap_or_default();
            name_cmp(&wire[..name_len(wire).unwrap_or(0)], owner)
        })
    }

    /// The records of one type at `owner` (wire form).
    pub fn rrset(&self, owner: &[u8], t: u16) -> impl Iterator<Item = Stored<'_>> {
        let i = self.find(owner).unwrap_or(usize::MAX - 1);
        self.at(i).filter(move |s| s.rtype == t)
    }

    /// The signatures over one type at `owner`.
    pub fn signatures(&self, owner: &[u8], t: u16) -> impl Iterator<Item = Stored<'_>> {
        self.rrset(owner, rtype::RRSIG)
            .filter(move |s| s.covered() == Some(t))
    }

    /// The `RRset` and, with `sigs`, its signatures; TTLs at most `ttl_max`.
    fn take(&self, i: usize, t: u16, sigs: bool, ttl_max: u32, out: &mut Vec<Rr>) {
        out.extend(
            self.at(i)
                .filter(|s| s.rtype == t || (sigs && s.covered() == Some(t)))
                .filter_map(|s| s.rr(ttl_max)),
        );
    }

    fn has(&self, i: usize, t: u16) -> bool {
        self.at(i).any(|s| s.rtype == t)
    }

    /// The SOA of a negative answer (RFC 2308: its TTL is at most the zone's minimum).
    fn negative(&self, sigs: bool) -> Vec<Rr> {
        let mut out = Vec::new();
        if let Ok(apex) = self.find(&[0]) {
            self.take(apex, rtype::SOA, sigs, self.minimum, &mut out);
        }
        out
    }

    /// Adds the NSEC record of the last signed owner at or before position `i`.
    fn nsec_before(&self, i: usize, out: &mut Vec<Rr>) {
        if let Some(i) = (0..=i.min(self.owners.len().saturating_sub(1)))
            .rev()
            .find(|i| self.has(*i, rtype::NSEC))
        {
            let mut add = Vec::new();
            self.take(i, rtype::NSEC, true, self.minimum, &mut add);
            if !add.iter().all(|r| out.contains(r)) {
                out.extend(add);
            }
        }
    }

    /// What a root server answers to `qname`/`qtype`, in the form the resolver uses. `None` for
    /// a question the copy is not asked (ANY, RRSIG, transfers): a root server is.
    #[must_use]
    pub fn outcome(&self, qname: &NameBuf, qtype: u16, dnssec_ok: bool) -> Option<Outcome> {
        if matches!(
            qtype,
            rtype::ANY | rtype::RRSIG | rtype::AXFR | rtype::IXFR | rtype::OPT
        ) {
            return None;
        }
        // A delegation at or above the name (its DS set is the root's own).
        for n in 1..=qname.label_count() {
            let cut = suffix(qname, n);
            let Ok(i) = self.find(cut.as_wire()) else {
                continue;
            };
            if !self.has(i, rtype::NS) || (qtype == rtype::DS && cut == *qname) {
                continue;
            }
            return self.referral(cut, i, dnssec_ok);
        }
        match self.find(qname.as_wire()) {
            Ok(i) if self.has(i, qtype) => {
                let mut records = Vec::new();
                self.take(i, qtype, dnssec_ok, u32::MAX, &mut records);
                Some(Outcome::Answer {
                    records,
                    next: None,
                })
            }
            // An alias in the root: not something this copy answers.
            Ok(i) if self.has(i, rtype::CNAME) => None,
            Ok(i) => {
                let mut authority = self.negative(dnssec_ok);
                if dnssec_ok {
                    self.nsec_before(i, &mut authority);
                }
                Some(Outcome::NoData {
                    chain: Vec::new(),
                    authority,
                })
            }
            Err(i) => {
                // `*` in the root would answer every name that isn't there.
                if self.find(b"\x01*\0").is_ok() {
                    return None;
                }
                let mut authority = self.negative(dnssec_ok);
                if dnssec_ok {
                    self.nsec_before(i.saturating_sub(1), &mut authority);
                }
                // An empty non-terminal: the next owner in canonical order is below the name.
                let mut next = NameBuf::default();
                if read_name(self.owner(i), 0, &mut next).is_ok() && next.is_subdomain_of(qname) {
                    return Some(Outcome::NoData {
                        chain: Vec::new(),
                        authority,
                    });
                }
                if dnssec_ok {
                    // The proof that no wildcard covers the name: the apex's range.
                    self.nsec_before(0, &mut authority);
                }
                Some(Outcome::NxDomain {
                    chain: Vec::new(),
                    authority,
                })
            }
        }
    }

    fn referral(&self, child: NameBuf, i: usize, dnssec_ok: bool) -> Option<Outcome> {
        let mut servers = Vec::new();
        self.take(i, rtype::NS, false, u32::MAX, &mut servers);
        let ns: Vec<NameBuf> = servers.iter().filter_map(Rr::target).collect();
        let mut glue = Vec::new();
        for n in &ns {
            if let Ok(g) = self.find(n.as_wire()) {
                glue.extend(
                    self.at(g)
                        .filter_map(|s| s.rr(u32::MAX))
                        .filter_map(|r| r.addr())
                        .map(|a| (*n, a)),
                );
            }
        }
        let mut ds = Vec::new();
        if dnssec_ok {
            self.take(i, rtype::DS, true, u32::MAX, &mut ds);
        }
        Some(Outcome::Referral {
            child,
            ttl: servers.iter().map(|r| r.ttl).min()?,
            ns,
            glue,
            ds,
        })
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_secs())
}

#[derive(Debug, Clone)]
struct Held {
    copy: Arc<RootCopy>,
    /// The end of the copy's life by the clock that no one can set back.
    fresh_until: Instant,
    /// The same by the wall clock, and no later than the signatures' end. A node that slept
    /// doesn't use a copy that ran out meanwhile.
    valid_until: u64,
}

/// Where the verified copy is kept, shared by every `recursive://` upstream that uses it.
#[derive(Debug, Default)]
pub struct RootSlot {
    held: parking_lot::RwLock<Option<Held>>,
    answers: AtomicU64,
}

impl RootSlot {
    /// Puts a **verified** copy in place. `signed_until` is the end of the shortest signature it
    /// was verified with (Unix seconds).
    pub fn install(&self, copy: RootCopy, signed_until: u64) {
        let copy = Arc::new(copy);
        *self.held.write() = Some(Self::lifetime(copy, signed_until));
    }

    fn lifetime(copy: Arc<RootCopy>, signed_until: u64) -> Held {
        let life = u64::from(copy.expire);
        Held {
            fresh_until: Instant::now() + Duration::from_secs(life),
            valid_until: unix_now().saturating_add(life).min(signed_until),
            copy,
        }
    }

    /// The serial held was seen again at a server: the copy's SOA expiry starts anew, never past
    /// `signed_until`.
    pub fn confirm(&self, signed_until: u64) {
        let mut h = self.held.write();
        if let Some(copy) = h.as_ref().map(|h| Arc::clone(&h.copy)) {
            *h = Some(Self::lifetime(copy, signed_until));
        }
    }

    /// Drops the copy.
    pub fn clear(&self) {
        *self.held.write() = None;
    }

    /// The copy and the end of its life (Unix seconds), expired or not.
    #[must_use]
    pub fn held(&self) -> Option<(Arc<RootCopy>, u64)> {
        self.held
            .read()
            .as_ref()
            .map(|h| (Arc::clone(&h.copy), h.valid_until))
    }

    /// The copy, unless there is none or it has expired (RFC 8806: an expired copy is not used).
    #[must_use]
    pub fn usable(&self) -> Option<Arc<RootCopy>> {
        self.held
            .read()
            .as_ref()
            .filter(|h| Instant::now() < h.fresh_until && unix_now() < h.valid_until)
            .map(|h| Arc::clone(&h.copy))
    }

    /// Questions answered from the copy since start.
    #[must_use]
    pub fn answers(&self) -> u64 {
        self.answers.load(Ordering::Relaxed)
    }

    pub(crate) fn count(&self) {
        self.answers.fetch_add(1, Ordering::Relaxed);
    }
}

/// `a` is newer than `b` (RFC 1982).
#[must_use]
pub fn serial_newer(a: u32, b: u32) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000_0000
}

async fn step<T>(f: impl Future<Output = std::io::Result<T>>) -> Result<T, TransferError> {
    tokio::time::timeout(STEP_TIMEOUT, f)
        .await
        .map_err(|_| TransferError::Timeout)?
        .map_err(|_| TransferError::Io)
}

async fn send(s: &mut TcpStream, id: u16, qtype: u16) -> Result<(), TransferError> {
    let mut buf = [0u8; 64];
    let len = build_query(
        &mut buf[2..],
        id,
        &NameBuf::default(),
        qtype,
        class::IN,
        false,
        None,
    )
    .map_err(|_| TransferError::Bad("the question can't be written"))?;
    let framed = u16::try_from(len).unwrap_or(0).to_be_bytes();
    buf[..2].copy_from_slice(&framed);
    step(s.write_all(&buf[..len + 2])).await
}

/// The next message: its ID and rcode are checked, its answer records returned.
async fn receive(s: &mut TcpStream, id: u16, buf: &mut Vec<u8>) -> Result<Vec<Rr>, TransferError> {
    let mut len = [0u8; 2];
    step(s.read_exact(&mut len)).await?;
    buf.resize(usize::from(u16::from_be_bytes(len)), 0);
    step(s.read_exact(buf)).await?;
    let h = Header::parse(buf).ok_or(TransferError::Bad("a message has no header"))?;
    if h.id != id || !h.flags.qr() {
        return Err(TransferError::Bad("a message is not the answer"));
    }
    let rc = u16::from(h.flags.rcode());
    if rc != rcode::NOERROR {
        return Err(TransferError::Refused(rc));
    }
    msg::answers_strict(buf).ok_or(TransferError::Bad("a message can't be read"))
}

fn root_soa_serial(r: &Rr) -> Option<u32> {
    if r.rtype != rtype::SOA || !r.name.is_root() {
        return None;
    }
    let p = r.rdata.len().checked_sub(20)?;
    let b = r.rdata.get(p..p + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Asks `server` for the root's serial and, when it is newer than `held`, for the whole zone
/// (AXFR, RFC 5936) on the same connection.
///
/// # Errors
/// The server can't be reached, refuses, or sends something that isn't a zone.
pub async fn transfer(
    server: SocketAddr,
    held: Option<u32>,
    source: Option<&dyn SourceAddr>,
) -> Result<Transfer, TransferError> {
    tokio::time::timeout(TRANSFER_TIMEOUT, transfer_inner(server, held, source))
        .await
        .map_err(|_| TransferError::Timeout)?
}

async fn transfer_inner(
    server: SocketAddr,
    held: Option<u32>,
    source: Option<&dyn SourceAddr>,
) -> Result<Transfer, TransferError> {
    let mut s = tokio::time::timeout(STEP_TIMEOUT, net::connect(server, source))
        .await
        .map_err(|_| TransferError::Timeout)?
        .map_err(|_| TransferError::Io)?;
    let mut buf = Vec::new();
    if let Some(held) = held {
        let id = rand::random();
        send(&mut s, id, rtype::SOA).await?;
        let serial = receive(&mut s, id, &mut buf)
            .await?
            .iter()
            .find_map(root_soa_serial)
            .ok_or(TransferError::Bad("no SOA record"))?;
        if serial == held {
            return Ok(Transfer::Unchanged);
        }
        if !serial_newer(serial, held) {
            return Ok(Transfer::Older);
        }
    }
    let id = rand::random();
    send(&mut s, id, rtype::AXFR).await?;
    let mut zone = Builder::default();
    let mut first: Option<Rr> = None;
    let mut wire = 0usize;
    loop {
        let records = receive(&mut s, id, &mut buf).await?;
        wire += buf.len();
        if records.is_empty() {
            return Err(TransferError::Bad("an empty message"));
        }
        if wire > MAX_WIRE {
            return Err(TransferError::Bad("the zone is too large"));
        }
        let mut records = records.into_iter();
        while let Some(r) = records.next() {
            match &first {
                None if root_soa_serial(&r).is_some() => {
                    zone.push(&r).map_err(TransferError::Bad)?;
                    first = Some(r);
                }
                None => return Err(TransferError::Bad("it doesn't start with the SOA record")),
                // The SOA again ends the zone (RFC 5936 §2.2).
                Some(f) if r.rtype == rtype::SOA => {
                    if r != *f || records.next().is_some() {
                        return Err(TransferError::Bad("it doesn't end with its SOA record"));
                    }
                    return zone.finish().map(Transfer::New).map_err(TransferError::Bad);
                }
                Some(_) => zone.push(&r).map_err(TransferError::Bad)?,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn n(s: &str) -> NameBuf {
        NameBuf::from_presentation(s).unwrap()
    }

    fn rr(name: &str, t: u16, rdata: Vec<u8>) -> Rr {
        Rr {
            name: n(name),
            rtype: t,
            class: 1,
            ttl: 172_800,
            rdata,
        }
    }

    fn soa(serial: u32) -> Rr {
        let mut d = n("a.root-servers.net").as_wire().to_vec();
        d.extend(n("nstld.example").as_wire());
        for v in [serial, 1800, 900, 604_800, 86_400] {
            d.extend(v.to_be_bytes());
        }
        rr("", rtype::SOA, d)
    }

    fn zone() -> RootCopy {
        let mut b = Builder::default();
        let ns = |s: &str| n(s).as_wire().to_vec();
        for r in [
            rr("org", rtype::NS, ns("a.nic.org")),
            rr("a.nic.org", rtype::A, vec![192, 0, 2, 3]),
            rr("com", rtype::NS, ns("a.gtld.net")),
            rr("com", rtype::DS, vec![1, 2, 3, 4]),
            rr("com", rtype::NSEC, vec![1]),
            rr("com", rtype::NS, ns("a.gtld.net")),
            rr("net", rtype::NS, ns("a.gtld.net")),
            rr("net", rtype::NSEC, vec![2]),
            rr("a.gtld.net", rtype::A, vec![192, 0, 2, 1]),
            rr("a.gtld.net", rtype::AAAA, vec![0; 16]),
            rr("", rtype::NSEC, vec![0]),
            rr("", rtype::NS, ns("a.root-servers.net")),
            rr("deep.ent", rtype::NS, ns("a.gtld.net")),
            soa(7),
        ] {
            b.push(&r).unwrap();
        }
        b.finish().unwrap()
    }

    /// REQ: DNS-909 — canonical order (RFC 4034 §6.1's own example), duplicates dropped.
    #[test]
    fn dns_909_the_copy_is_in_canonical_order() {
        let order = [
            "example",
            "a.example",
            "yljkjljk.a.example",
            "z.a.example",
            "zabc.a.example",
            "z.example",
            "\\001.z.example",
            "*.z.example",
            "\\200.z.example",
        ];
        for w in order.windows(2) {
            let (a, b) = (n(w[0]), n(w[1]));
            assert_eq!(name_cmp(a.as_wire(), b.as_wire()), Cmp::Less, "{w:?}");
            assert_eq!(name_cmp(b.as_wire(), a.as_wire()), Cmp::Greater, "{w:?}");
        }
        let z = zone();
        assert_eq!(z.rrset(n("com").as_wire(), rtype::NS).count(), 1);
        assert_eq!((z.serial, z.expire), (7, 604_800));
    }

    /// REQ: DNS-909 — what a root server answers: a referral with glue (the DS set only with
    /// DO), the root's own records, the DS question at a cut, a missing type, a missing name.
    #[test]
    fn dns_909_the_copy_answers_like_a_root_server() {
        let z = zone();
        match z.outcome(&n("www.example.com"), rtype::A, true).unwrap() {
            Outcome::Referral {
                child,
                ns,
                glue,
                ds,
                ..
            } => {
                assert_eq!((child, ns), (n("com"), vec![n("a.gtld.net")]));
                assert_eq!(glue.len(), 2);
                assert_eq!(ds.len(), 1);
            }
            o => panic!("{o:?}"),
        }
        assert!(matches!(
            z.outcome(&n("com"), rtype::NS, false).unwrap(),
            Outcome::Referral { ds, .. } if ds.is_empty()
        ));
        assert!(matches!(
            z.outcome(&n("com"), rtype::DS, true).unwrap(),
            Outcome::Answer { records, .. } if records.len() == 1
        ));
        assert!(matches!(
            z.outcome(&n(""), rtype::NS, true).unwrap(),
            Outcome::Answer { records, .. } if records.len() == 1
        ));
        // No DS: the cut's own NSEC record shows it.
        match z.outcome(&n("net"), rtype::DS, true).unwrap() {
            Outcome::NoData { authority, .. } => {
                assert!(
                    authority
                        .iter()
                        .any(|r| r.rtype == rtype::NSEC && r.name == n("net"))
                );
                assert!(
                    authority
                        .iter()
                        .any(|r| r.rtype == rtype::SOA && r.ttl == 86_400)
                );
            }
            o => panic!("{o:?}"),
        }
        // `ent` has nothing itself, but a name below it.
        assert!(matches!(
            z.outcome(&n("ent"), rtype::A, true).unwrap(),
            Outcome::NoData { .. }
        ));
        // `missing` sorts between `com` and `net`; the glue below `com`'s range has no NSEC.
        match z.outcome(&n("a.missing"), rtype::A, true).unwrap() {
            Outcome::NxDomain { authority, .. } => {
                let nsec: Vec<_> = authority
                    .iter()
                    .filter(|r| r.rtype == rtype::NSEC)
                    .map(|r| r.name)
                    .collect();
                assert_eq!(nsec, [n("com"), n("")]);
            }
            o => panic!("{o:?}"),
        }
        assert!(z.outcome(&n(""), rtype::ANY, false).is_none());
    }

    /// REQ: DNS-909 — AC (3): an expired copy is not used, by either clock.
    #[test]
    fn dns_909_an_expired_copy_is_not_used() {
        let s = RootSlot::default();
        s.install(zone(), unix_now() + 1000);
        assert!(s.usable().is_some());
        s.confirm(unix_now());
        assert!(s.usable().is_none(), "the signatures ran out");
        assert!(s.held().is_some());
        s.confirm(unix_now() + 1000);
        assert!(s.usable().is_some());
        let mut z = zone();
        z.expire = 0;
        s.install(z, unix_now() + 1000);
        assert!(s.usable().is_none(), "the SOA expiry passed");
    }

    /// REQ: DNS-909 — a transfer can't fill the memory: records and bytes are both limited.
    #[test]
    fn dns_909_a_copy_has_a_largest_size() {
        let mut b = Builder::default();
        let small = rr("x", rtype::A, vec![0; 4]);
        for _ in 0..MAX_RECORDS {
            b.push(&small).unwrap();
        }
        assert!(b.push(&small).is_err());
        let mut b = Builder::default();
        let large = rr("x", rtype::TXT, vec![0; 65_000]);
        let fits = (0..1000).take_while(|_| b.push(&large).is_ok()).count();
        assert!((200..=MAX_BYTES / 65_000).contains(&fits), "{fits}");
    }

    /// REQ: DNS-909 — a zone that can't be put into canonical form, or has no SOA, is refused.
    #[test]
    fn dns_909_a_zone_that_is_not_one_is_refused() {
        let mut b = Builder::default();
        assert!(b.push(&rr("x", 17, vec![0, 0])).is_err());
        let mut chaos = rr("x", rtype::A, vec![0; 4]);
        chaos.class = 3;
        assert!(b.push(&chaos).is_err());
        assert!(b.finish().is_err());
        let mut b = Builder::default();
        b.push(&soa(1)).unwrap();
        b.push(&soa(2)).unwrap();
        assert!(b.finish().is_err());
        assert!(serial_newer(1, u32::MAX) && !serial_newer(5, 5) && !serial_newer(4, 5));
    }
}
