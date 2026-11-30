//! Turning an upstream response into a cache entry, and writing an entry back out on a hit.
//!
//! REQ: DNS-006 — wire-format storage with TTL offsets; TTL clamps; negative caching
//! (RFC 2308); SERVFAIL caching (RFC 9520). `spec/03` §4.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use wrendns_proto::{
    EdnsOut, FlagBit, HEADER_LEN, NameBuf, Query, Section, append_opt, header, patch_ttls_packed,
    rcode, read_name, records, rtype, set_ttls, set_ttls_packed, summarize,
};

use crate::CachePolicy;

/// A cached response, stored with ID 0, without OPT, TTLs already clamped.
///
/// REQ: NFR-002 (T10.2) — one allocation per entry: `data` holds the TTL offsets (little-endian
/// `u16`s), then the name, then the answer. Three boxes and an `Instant` cost about 100 bytes
/// more per entry (two allocations' rounding, three fat pointers, 16 bytes of `Instant`).
#[derive(Debug)]
pub(crate) struct Entry {
    data: Box<[u8]>,
    /// Number of TTL offsets (2 bytes each, at the start of `data`).
    offsets: u16,
    /// Length of the normalized qname (wire format) after the offsets; compared on every hit so
    /// a hash collision is a miss.
    name_len: u16,
    /// End of the question section (start of answers), within the answer.
    pub(crate) question_end: u16,
    /// REQ: OBS-902 (ADR-1122 section 1) — where the RDATA of the first A or AAAA record of the
    /// answer section starts in `wire()`, with [`ANSWER_V6`] set for an AAAA record (0: none, or
    /// the question is not an A or AAAA, or the offset does not fit in 15 bits). The answer is
    /// written over the same offsets, so a hit hands it on with no parse. In the struct's
    /// padding: `size_of::<Entry>()` stays 40 (a test pins it).
    pub(crate) answer_at: u16,
    /// When the entry was stored: tenths of a second since [`epoch`].
    inserted: u32,
    /// Seconds the entry is fresh for.
    pub(crate) ttl: u32,
    pub(crate) hits: u32,
    pub(crate) prefetch_signaled: bool,
}

/// REQ: OBS-902 — set in an `answer_at` value whose address is an IPv6 one (16 bytes, else 4).
pub const ANSWER_V6: u16 = 0x8000;

/// REQ: OBS-902 — where an `answer_at` value points and how long the address is: the offset of
/// its first byte and 4 or 16.
#[inline]
pub const fn answer_span(at: u16) -> (usize, usize) {
    // 4 << 0 = 4, 4 << 2 = 16: no branch on the query path.
    ((at & !ANSWER_V6) as usize, 4usize << ((at >> 15) * 2))
}

/// The value of `Entry::answer_at` for a record of this type and data offset (0 if it does not fit).
fn answer_value(rtype_: u16, rdata_off: usize) -> u16 {
    match u16::try_from(rdata_off) {
        Ok(off) if off != 0 && off < ANSWER_V6 => {
            if rtype_ == rtype::AAAA {
                off | ANSWER_V6
            } else {
                off
            }
        }
        _ => 0,
    }
}

/// The reference point for `Entry::inserted`. Set a month back where the clock allows, so an
/// entry restored from disk with an age (warm start) still fits after it.
fn epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(|| {
        let now = Instant::now();
        [30 * 86_400, 86_400, 3_600]
            .iter()
            .find_map(|&s| now.checked_sub(Duration::from_secs(s)))
            .unwrap_or(now)
    })
}

/// Tenths of a second since [`epoch`] (saturating; 13 years fit in a `u32`).
pub(crate) fn tenths(t: Instant) -> u32 {
    u32::try_from(t.saturating_duration_since(epoch()).as_millis() / 100).unwrap_or(u32::MAX)
}

/// REQ: OBS-021 — when an entry stops being fresh, in [`tenths`] (the cache's sizing clock).
pub(crate) fn expires(e: &Entry) -> u32 {
    e.inserted.saturating_add(e.ttl.saturating_mul(10))
}

impl Entry {
    /// Packs the parts into one allocation. `None` if a part is too large to describe.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        name: &[u8],
        wire: &[u8],
        offsets: &[u16],
        question_end: u16,
        answer_at: u16,
        inserted: u32,
        ttl: u32,
        hits: u32,
    ) -> Option<Self> {
        let mut data = Vec::with_capacity(offsets.len() * 2 + name.len() + wire.len());
        for o in offsets {
            data.extend_from_slice(&o.to_le_bytes());
        }
        data.extend_from_slice(name);
        data.extend_from_slice(wire);
        Some(Self {
            data: data.into_boxed_slice(),
            offsets: u16::try_from(offsets.len()).ok()?,
            name_len: u16::try_from(name.len()).ok()?,
            question_end,
            answer_at,
            inserted,
            ttl,
            hits,
            prefetch_signaled: false,
        })
    }

    /// An entry restored with its age (warm start): `None` if it would predate the epoch.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn restore(
        name: &[u8],
        wire: &[u8],
        offsets: &[u16],
        question_end: u16,
        age_secs: u32,
        now: Instant,
        ttl: u32,
        hits: u32,
    ) -> Option<Self> {
        let inserted = tenths(now).checked_sub(age_secs.checked_mul(10)?)?;
        // The offset is not stored on disk: found again, for the question's type, as `prepare` does.
        let q_end = usize::from(question_end);
        let qtype = q_end
            .checked_sub(4)
            .and_then(|at| wire.get(at..at + 2))
            .map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
        let answer_at = first_answer(wire, qtype).unwrap_or(0);
        Self::new(
            name,
            wire,
            offsets,
            question_end,
            answer_at,
            inserted,
            ttl,
            hits,
        )
    }

    fn name_start(&self) -> usize {
        usize::from(self.offsets) * 2
    }

    fn wire_start(&self) -> usize {
        self.name_start() + usize::from(self.name_len)
    }

    /// The TTL offsets, packed (little-endian `u16`s).
    pub(crate) fn packed_offsets(&self) -> &[u8] {
        &self.data[..self.name_start()]
    }

    pub(crate) fn ttl_offsets(&self) -> impl Iterator<Item = u16> + '_ {
        self.packed_offsets()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|o| u16::from_le_bytes(*o))
    }

    pub(crate) fn name(&self) -> &[u8] {
        &self.data[self.name_start()..self.wire_start()]
    }

    pub(crate) fn wire(&self) -> &[u8] {
        &self.data[self.wire_start()..]
    }

    /// REQ: DNS-006, DNS-007 — a cached SERVFAIL (RFC 9520): fresh for its few seconds, never
    /// served stale.
    pub(crate) fn is_servfail(&self) -> bool {
        self.wire()
            .get(3)
            .is_some_and(|b| u16::from(b & 0x0f) == rcode::SERVFAIL)
    }

    /// Memory cost used for the byte budget: the data, the entry itself, its slot in the map
    /// (a 32-byte key beside it, at the map's typical load), its queue slot, and the
    /// allocator's rounding. Measured with `bench/memprobe.py` (T10.2).
    pub(crate) fn weight(&self) -> usize {
        const OVERHEAD: usize = 160;
        self.data.len() + OVERHEAD
    }

    pub(crate) fn elapsed_secs(&self, now: Instant) -> u32 {
        tenths(now).saturating_sub(self.inserted) / 10
    }
}

/// REQ: OBS-902 — the `answer_at` value for the first A or AAAA record of the answer section of
/// `msg` (which answers a question of type `qtype`), when the question is an A or AAAA and the
/// record's length is that of its type; `None` otherwise (ADR-1122 section 1: the other types
/// record none, and `ipv4hint` and `ipv6hint` are not answers).
pub(crate) fn first_answer(msg: &[u8], qtype: u16) -> Option<u16> {
    if qtype != rtype::A && qtype != rtype::AAAA {
        return None;
    }
    for r in records(msg).ok()?.flatten() {
        if r.section != Section::Answer {
            break;
        }
        if r.rtype == qtype
            && ((qtype == rtype::A && r.rdlen == 4) || (qtype == rtype::AAAA && r.rdlen == 16))
        {
            return Some(answer_value(r.rtype, r.rdata_off)).filter(|v| *v != 0);
        }
    }
    None
}

/// Why a response was not cached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Uncacheable {
    Malformed,
    /// Question section doesn't match the query (wrong name/type/class or QDCOUNT != 1).
    QuestionMismatch,
    Truncated,
    /// REFUSED, NOTIMP, FORMERR, ...
    Rcode(u16),
    /// Negative answer without an SOA (RFC 2308 §5: SHOULD NOT be cached).
    NegativeWithoutSoa,
    ZeroTtl,
    /// OPT not the last record; stripping it could break compression pointers.
    OptNotLast,
    Disabled,
}

/// The checks both [`prepare`] and [`render`] make before they read the records: the response
/// parses, holds one question, and that question is the client's byte for byte in length. Returns
/// the summary and where the question section ends.
fn check_question(
    q: &Query<'_>,
    resp: &[u8],
    reject_tc: bool,
) -> Result<(wrendns_proto::ResponseSummary, usize), Uncacheable> {
    let s = summarize(resp).map_err(|_| Uncacheable::Malformed)?;
    if reject_tc && s.header.flags.tc() {
        return Err(Uncacheable::Truncated);
    }
    if s.header.qdcount != 1 {
        return Err(Uncacheable::QuestionMismatch);
    }
    let mut name = NameBuf::default();
    let qend = read_name(resp, HEADER_LEN, &mut name).map_err(|_| Uncacheable::Malformed)?;
    let qtype = resp
        .get(qend..qend + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]));
    let qclass = resp
        .get(qend + 2..qend + 4)
        .map(|b| u16::from_be_bytes([b[0], b[1]]));
    // The stored question must be byte-for-byte the same length as the client's so the
    // client's question can be written over it on a hit (no compression in the question).
    let question_end = qend + 4;
    if name != q.qname
        || qtype != Some(q.qtype)
        || qclass != Some(q.qclass)
        || question_end != q.question_end
    {
        return Err(Uncacheable::QuestionMismatch);
    }
    Ok((s, question_end))
}

/// What the one walk over a response's records finds: where the last record that is not the OPT
/// ends, the ARCOUNT without the OPT, and the answer address (see [`Entry::answer_at`]).
struct Scan {
    end: usize,
    arcount: u16,
    answer_at: u16,
}

/// REQ: OBS-902 — the one walk over `resp`'s records, for [`finish`] (which also collects the
/// TTLs through `each`) and for [`render`] (which needs only the end, the ARCOUNT and the answer
/// address). Strips the OPT (only if it is the last record) so the entry ends with the last
/// record: bytes after it would sit between the records and the OPT appended for an EDNS client,
/// which then doesn't parse (NFR-004, fuzz target `cache_response`).
// Always inlined: two callers, each wants the walk as one loop with its own closure in it (measured:
// ADR-1122 section 1's gate counts the instructions of this walk on every miss).
#[allow(clippy::inline_always)]
#[inline(always)]
fn scan(
    q: &Query<'_>,
    resp: &[u8],
    s: &wrendns_proto::ResponseSummary,
    question_end: usize,
    mut each: impl FnMut(&wrendns_proto::Record) -> Result<(), Uncacheable>,
) -> Result<Scan, Uncacheable> {
    let mut end = question_end;
    let mut arcount = s.header.arcount;
    let mut seen_opt = false;
    // REQ: OBS-902 — the record the answer address is in: an A (4 bytes) for an A question, an
    // AAAA (16, and `ANSWER_V6` in the value) for an AAAA one; for any other question no record
    // matches (a length no record has).
    let (want_len, want_v6) = match q.qtype {
        rtype::A => (4, 0),
        rtype::AAAA => (16, ANSWER_V6),
        _ => (u16::MAX, 0),
    };
    let mut answer_at = 0u16;
    for r in records(resp).map_err(|_| Uncacheable::Malformed)? {
        let r = r.map_err(|_| Uncacheable::Malformed)?;
        if seen_opt {
            return Err(Uncacheable::OptNotLast);
        }
        if r.is_opt() {
            seen_opt = true;
            arcount = arcount.saturating_sub(1);
            continue;
        }
        end = r.rdata_off + usize::from(r.rdlen);
        // REQ: OBS-902 — noted in the walk that finds the end: the first A or AAAA of the answer
        // section (the other sections' addresses are not the answer).
        if r.rtype == q.qtype
            && r.rdlen == want_len
            && answer_at == 0
            && r.section == Section::Answer
            && let Ok(off) = u16::try_from(r.rdata_off)
            && off < ANSWER_V6
        {
            answer_at = off | want_v6;
        }
        each(&r)?;
    }
    Ok(Scan {
        end,
        arcount,
        answer_at,
    })
}

/// Builds a cache entry for `resp`, which answered `q` (qname already normalized), under the
/// cache's TTL rules.
pub(crate) fn prepare(
    q: &Query<'_>,
    resp: &[u8],
    policy: &CachePolicy,
    now: Instant,
) -> Result<Entry, Uncacheable> {
    let (s, question_end) = check_question(q, resp, true)?;

    // REQ: DNS-006 — TTL policy.
    let negative = s.rcode == rcode::NXDOMAIN || (s.rcode == rcode::NOERROR && s.answers == 0);
    let (ttl, cap) = match s.rcode {
        rcode::SERVFAIL => (policy.servfail_ttl, policy.servfail_ttl),
        _ if negative => {
            let neg = s.negative_ttl.ok_or(Uncacheable::NegativeWithoutSoa)?;
            let t = neg.min(policy.negative_ttl_max).max(policy.min_ttl);
            (t, t)
        }
        rcode::NOERROR => {
            // max-then-min rather than clamp(): never panics even if min_ttl > max_ttl.
            let t = s
                .min_ttl
                .unwrap_or(0)
                .max(policy.min_ttl)
                .min(policy.max_ttl);
            (t, policy.max_ttl)
        }
        other => return Err(Uncacheable::Rcode(other)),
    };
    if ttl == 0 {
        return Err(Uncacheable::ZeroTtl);
    }
    finish(q, resp, &s, ttl, cap, policy.min_ttl, question_end, now)
}

/// Strips OPT, collects TTL offsets, clamps TTLs into `[min_ttl, cap]`, and builds the entry.
#[allow(clippy::too_many_arguments)]
fn finish(
    q: &Query<'_>,
    resp: &[u8],
    s: &wrendns_proto::ResponseSummary,
    ttl: u32,
    cap: u32,
    min_ttl: u32,
    question_end: usize,
    now: Instant,
) -> Result<Entry, Uncacheable> {
    let mut offsets = Vec::new();
    let mut ttls = Vec::new();
    let found = scan(q, resp, s, question_end, |r| {
        offsets.push(u16::try_from(r.ttl_off).map_err(|_| Uncacheable::Malformed)?);
        ttls.push(r.ttl);
        Ok(())
    })?;
    let mut entry = Entry::new(
        q.qname.as_wire(),
        &resp[..found.end],
        &offsets,
        u16::try_from(question_end).map_err(|_| Uncacheable::Malformed)?,
        found.answer_at,
        tenths(now),
        ttl,
        0,
    )
    .ok_or(Uncacheable::Malformed)?;
    let start = entry.wire_start();
    let wire = &mut entry.data[start..];
    header::set_id(wire, 0);
    wire[10..12].copy_from_slice(&found.arcount.to_be_bytes());
    // Clamp each record's TTL into [min_ttl, cap] so clients never see more than we allow.
    for (&off, &t) in offsets.iter().zip(&ttls) {
        let clamped = t.max(min_ttl).min(cap);
        set_ttls(wire, &[off], clamped);
    }
    Ok(entry)
}

/// REQ: OBS-902, NFR-001 (ADR-1122 section 1) — writes the upstream's answer `resp` for `client`
/// into `out` as it came (its own TTLs, no cache rules), with the offset of the first A or AAAA
/// address of what is written (0: none). The bytes are the ones that `prepare` with no TTL rules
/// and [`write`] made before; it shares their checks and their one walk ([`check_question`],
/// [`scan`]) but builds no entry: no TTL vectors, no second copy of the answer, no TTL patching
/// (every offset was patched by an age of 0). A miss pays the walk for the answer address here
/// once, beside the insert's own.
pub(crate) fn render(
    q: &Query<'_>,
    resp: &[u8],
    client: &Client<'_>,
    out: &mut [u8],
) -> Option<(usize, u16)> {
    let (s, qend) = check_question(q, resp, false).ok()?;
    let found = scan(q, resp, &s, qend, |_| Ok(())).ok()?;
    let wire = &resp[..found.end];
    if client.question.len() != qend - HEADER_LEN {
        return None;
    }
    // REQ: DNS-005 — too big for the caller's buffer: served truncated (TC=1, the question only).
    let truncated = out.len() < wire.len();
    let len = if truncated { qend } else { wire.len() };
    out.get_mut(..len)?.copy_from_slice(&wire[..len]);
    header::set_id(out, client.id);
    out[10..12].copy_from_slice(&found.arcount.to_be_bytes());
    let mut flags = header::flags(out)
        .with(FlagBit::Rd, client.rd)
        .with(FlagBit::Aa, false)
        .with(FlagBit::Tc, truncated);
    if !client.ad_ok {
        flags = flags.with(FlagBit::Ad, false);
    }
    header::set_flags(out, flags);
    out[HEADER_LEN..qend].copy_from_slice(client.question);
    if truncated {
        out[6..HEADER_LEN].fill(0); // no records follow
    }
    let len = match &client.edns {
        Some(edns) => append_opt(out, len, edns).ok()?,
        None => len,
    };
    Some((len, found.answer_at))
}

#[cfg(test)]
mod size {
    /// REQ: OBS-902 (ADR-1122 section 1) — `answer_at` sits in the padding: a cached answer costs
    /// no more memory than before.
    #[test]
    fn obs_902_entry_size_is_pinned() {
        assert_eq!(std::mem::size_of::<super::Entry>(), 40);
    }
}

/// Client-specific parts of a response built from the cache.
#[derive(Clone, Copy, Debug)]
pub struct Client<'a> {
    pub id: u16,
    pub rd: bool,
    /// The client's question bytes exactly as sent (0x20 case preserved).
    pub question: &'a [u8],
    /// Whether the client may see AD=1 (it set DO or AD; RFC 6840 §5.8).
    pub ad_ok: bool,
    /// OPT to append (only for EDNS clients), possibly carrying an EDE.
    pub edns: Option<EdnsOut<'a>>,
}

impl<'a> Client<'a> {
    pub fn from_query(q: &Query<'a>, edns: Option<EdnsOut<'a>>) -> Self {
        Self {
            id: q.header.id,
            rd: q.header.flags.rd(),
            question: q.question_bytes(),
            ad_ok: q.header.flags.ad() || q.edns.is_some_and(|e| e.dnssec_ok),
            edns,
        }
    }
}

/// Writes `e` for `client` into `out`. `ttl_override` sets every TTL (serve-stale); otherwise
/// TTLs count down by the entry's age. An answer that doesn't fit `out` is written truncated
/// (TC=1, the question only). Returns `None` only if even that doesn't fit. Allocation-free.
pub(crate) fn write(
    e: &Entry,
    client: &Client<'_>,
    now: Instant,
    ttl_override: Option<u32>,
    out: &mut [u8],
) -> Option<usize> {
    let wire = e.wire();
    let qend = usize::from(e.question_end);
    if client.question.len() != qend - HEADER_LEN {
        return None;
    }
    // REQ: DNS-005 — too big for the caller's buffer (a UDP worker's): served truncated from
    // the cache, so the client retries over TCP where it fits, instead of being treated as
    // a miss and resolved upstream again on every UDP query.
    let truncated = out.len() < wire.len();
    let len = if truncated { qend } else { wire.len() };
    out.get_mut(..len)?.copy_from_slice(&wire[..len]);
    header::set_id(out, client.id);
    let mut flags = header::flags(out)
        .with(FlagBit::Rd, client.rd)
        .with(FlagBit::Aa, false)
        .with(FlagBit::Tc, truncated);
    if !client.ad_ok {
        flags = flags.with(FlagBit::Ad, false);
    }
    header::set_flags(out, flags);
    out[HEADER_LEN..qend].copy_from_slice(client.question);
    if truncated {
        out[6..HEADER_LEN].fill(0); // no records follow
    } else {
        match ttl_override {
            Some(t) => set_ttls_packed(&mut out[..len], e.packed_offsets(), t),
            None => {
                patch_ttls_packed(&mut out[..len], e.packed_offsets(), e.elapsed_secs(now), 0);
            }
        }
    }
    match &client.edns {
        Some(edns) => append_opt(out, len, edns).ok(),
        None => Some(len),
    }
}
