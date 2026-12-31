//! `QueryEvent` and `UpstreamEvent` (OBS-001), and their ring record encoding.
//!
//! A record is `len: u16 | kind: u8 | fields | name | answer`, little-endian. Query records carry the
//! full wire-format qname (lowercased), so long names (the interesting ones for DGA and
//! anomaly detection) are never truncated; a typical record is ~90 bytes (ADR-026). REQ: OBS-902
//! (ADR-1122 section 1) — the fixed part ends with a tag byte (0, 4 or 16) and the answer address
//! of that many bytes follows the name.

use std::fmt::Write as _;

use crate::{Proto, Status};

/// Longest wire-format name (RFC 1035 §2.3.4).
pub const MAX_NAME: usize = 255;
/// Fixed part of a query record, including the length and kind bytes and the answer's tag byte.
const QUERY_HEADER: usize = 62;
/// Size of an upstream record.
const UPSTREAM_LEN: usize = 21;
/// Largest record: the fixed part, the longest name and an IPv6 answer address.
pub const MAX_RECORD: usize = QUERY_HEADER + MAX_NAME + 16;

const KIND_QUERY: u8 = 1;
const KIND_UPSTREAM: u8 = 2;

/// What decided a filtered query (FLT-013 attribution).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    pub list: u16,
    pub kind: RuleKind,
    /// An allow rule (the query was resolved normally because of it).
    pub allow: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RuleKind {
    Domain = 1,
    Modifier = 2,
    Regex = 3,
    /// A CNAME target in the answer was blocked (FLT-007).
    Cname = 4,
    /// A quick rule decided (T6.12, ADR-067); `list` holds the rule's 16-bit reference.
    Quick = 5,
    /// REQ: FLT-010 (T7.10) — a schedule blocked everything; `list` holds its reference.
    Schedule = 6,
    /// REQ: FLT-015 (T7.20) — an answer address was refused (rebinding protection or a
    /// blocked range).
    AnswerIp = 7,
}

impl RuleKind {
    fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Domain,
            2 => Self::Modifier,
            3 => Self::Regex,
            4 => Self::Cname,
            5 => Self::Quick,
            6 => Self::Schedule,
            7 => Self::AnswerIp,
            _ => return None,
        })
    }
    pub const fn label(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Modifier => "modifier",
            Self::Regex => "regex",
            Self::Cname => "cname",
            Self::Quick => "quick",
            Self::Schedule => "schedule",
            Self::AnswerIp => "answer_ip",
        }
    }
}

/// REQ: CLD-901 (T36.4, spec/14 §12.2) — the bit of [`QueryEvent::attempts`] that marks a query
/// that came over a relayed stream: its `client_ip` is what the cloud relay reported, not a host
/// that reached this node. A client query's row always carries 0 attempts (they are counted on
/// the upstream event), so the top bit is free and the row keeps its width.
pub const ATTEMPTS_RELAYED: u8 = 0x80;

/// REQ: API-908 (T42.5) - the bits of [`QueryEvent::attempts`] that say the client was identified by its client
/// ID, and that this ID came in a DoH path. For the sinks of this process: the query log keeps neither.
pub const ATTEMPTS_BY_ID: u8 = 0x40;
pub const ATTEMPTS_ID_IN_PATH: u8 = 0x20;
const ATTEMPTS_MARKS: u8 = ATTEMPTS_RELAYED | ATTEMPTS_BY_ID | ATTEMPTS_ID_IN_PATH;

/// One client transaction (`spec/06` §1). The qname travels next to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryEvent {
    /// Wall clock at the start of processing, in microseconds since the Unix epoch.
    pub ts_us: u64,
    /// Client address, IPv4 mapped into IPv6.
    pub client_ip: [u8; 16],
    /// Configured client index + 1; 0 = unknown device. The index is one of the configuration
    /// `numbered`: see [`crate::numbered`].
    pub client_ref: u32,
    /// The number of the configuration that answered the query.
    pub numbered: u16,
    /// Primary group index.
    pub group: u16,
    pub qtype: u16,
    pub qclass: u16,
    /// Response RCODE; `None` when nothing was sent.
    pub rcode: Option<u8>,
    pub status: Status,
    pub proto: Proto,
    /// The response's header flags word (QR, opcode, AA, TC, RD, RA, AD, CD, RCODE).
    pub flags: u16,
    pub rule: Option<Rule>,
    /// Upstream that answered (0 = none or unknown) and attempts made.
    pub upstream: u16,
    pub attempts: u8,
    /// Receive → send.
    pub t_total_us: u32,
    /// Time spent waiting for upstreams (0 when none were asked).
    pub t_upstream_us: u32,
    pub resp_size: u16,
    pub answers: u16,
}

impl QueryEvent {
    /// REQ: CLD-901 — the query came over a relayed stream (`client_ip` is the relay's claim): no
    /// reader of the log treats the address as a device of this node.
    pub const fn relayed(&self) -> bool {
        self.attempts & ATTEMPTS_RELAYED != 0
    }

    /// The upstream attempts made, without the marks.
    pub const fn attempts_made(&self) -> u8 {
        self.attempts & !ATTEMPTS_MARKS
    }

    /// REQ: API-908 - the client was identified by its client ID.
    pub const fn by_id(&self) -> bool {
        self.attempts & ATTEMPTS_BY_ID != 0
    }

    /// REQ: API-908 - and the ID came in a DoH path.
    pub const fn id_in_path(&self) -> bool {
        self.attempts & ATTEMPTS_ID_IN_PATH != 0
    }

    /// What the query log keeps of `attempts`: how a device was identified is not part of it.
    pub const fn attempts_logged(&self) -> u8 {
        self.attempts & !(ATTEMPTS_BY_ID | ATTEMPTS_ID_IN_PATH)
    }
}

/// One upstream exchange (`spec/06` §1), including prefetches and coalesced misses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpstreamEvent {
    pub ts_us: u64,
    /// The number of the configuration `upstream` is a place of ([`crate::numbered`]).
    pub numbered: u16,
    /// Upstream ID (config order, from 1) that answered; 0 when every attempt failed.
    pub upstream: u16,
    pub latency_us: u32,
    pub ok: bool,
    pub attempts: u8,
}

/// REQ: OBS-020 (T11.3) — the name WrenDNS's own listener probes ask (wire format,
/// lowercase): under `.invalid` (RFC 6761), so it's answered NXDOMAIN without an upstream.
pub const PROBE_NAME: &[u8] = b"\x05probe\x07wrendns\x07invalid\x00";
/// REQ: OBS-020 (ADR-1028) — the name before the rename, still recognised while nodes of both
/// versions run: a node not yet upgraded probes with it, and its queries stay out of the stats.
pub const LEGACY_PROBE_NAME: &[u8] = b"\x05probe\x08telltale\x07invalid\x00"; // rebrand:keep

impl Record {
    /// REQ: OBS-020 — one of WrenDNS's own listener probes: counted in the metrics like
    /// any query, but kept out of the query log, analytics, and exports.
    pub fn is_probe(&self) -> bool {
        matches!(self, Self::Query(_, n, _) if n.as_wire() == PROBE_NAME || n.as_wire() == LEGACY_PROBE_NAME)
    }
}

/// A decoded record.
// Decoded by value on the aggregator thread only; boxing the name would allocate per event.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Record {
    /// A client transaction, its qname, and the first A or AAAA address of the answer sent.
    Query(QueryEvent, Name, Answer),
    Upstream(UpstreamEvent),
}

/// REQ: OBS-902 (ADR-1122 section 1) — the first A or AAAA address of the answer a client was
/// sent, inline (the record's decoded form only; `QueryEvent` stays 64 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Answer {
    /// 0 (none), 4 or 16.
    len: u8,
    addr: [u8; 16],
}

impl Answer {
    /// No address recorded.
    pub const NONE: Self = Self {
        len: 0,
        addr: [0; 16],
    };

    /// The address in `bytes` (4 or 16 bytes), else none.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut a = Self::NONE;
        if bytes.len() == 4 || bytes.len() == 16 {
            a.addr[..bytes.len()].copy_from_slice(bytes);
            a.len = u8::try_from(bytes.len()).unwrap_or(0);
        }
        a
    }

    /// An IPv4 address.
    #[inline]
    pub fn v4(b: [u8; 4]) -> Self {
        let mut addr = [0; 16];
        addr[..4].copy_from_slice(&b);
        Self { len: 4, addr }
    }

    /// An IPv6 address.
    #[inline]
    pub fn v6(b: [u8; 16]) -> Self {
        Self { len: 16, addr: b }
    }

    /// The address bytes (4 or 16), or an empty slice.
    pub fn as_bytes(&self) -> &[u8] {
        &self.addr[..usize::from(self.len)]
    }

    pub const fn is_none(&self) -> bool {
        self.len == 0
    }

    /// The address in the query log's and the API's one form: 16 bytes, an IPv4 address
    /// v4-mapped (as the client address is kept; `agg::client_text` renders both).
    pub fn mapped(&self) -> Option<[u8; 16]> {
        match self.len {
            4 => {
                let mut m = [0u8; 16];
                m[10] = 0xFF;
                m[11] = 0xFF;
                m[12..].copy_from_slice(&self.addr[..4]);
                Some(m)
            }
            16 => Some(self.addr),
            _ => None,
        }
    }

    /// The address as an `IpAddr`.
    pub fn ip(&self) -> Option<std::net::IpAddr> {
        match self.len {
            4 => Some(
                std::net::Ipv4Addr::new(self.addr[0], self.addr[1], self.addr[2], self.addr[3])
                    .into(),
            ),
            16 => Some(std::net::Ipv6Addr::from(self.addr).into()),
            _ => None,
        }
    }
}

/// A wire-format name, inline.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Name {
    len: u8,
    bytes: [u8; MAX_NAME],
}

impl Default for Name {
    fn default() -> Self {
        Self {
            len: 0,
            bytes: [0; MAX_NAME],
        }
    }
}

impl std::fmt::Debug for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.dotted())
    }
}

impl Name {
    /// A name from wire format (truncated to `MAX_NAME` bytes).
    pub fn from_wire(wire: &[u8]) -> Self {
        let mut n = Self::default();
        let len = wire.len().min(MAX_NAME);
        n.bytes[..len].copy_from_slice(&wire[..len]);
        n.len = u8::try_from(len).unwrap_or(u8::MAX);
        n
    }

    /// Wire format (labels with length bytes, ending in the root), or empty if unknown.
    pub fn as_wire(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Presentation form without the trailing dot (`ads.example.com`; the root is `.`).
    pub fn dotted(&self) -> String {
        dotted(self.as_wire())
    }
}

/// Presentation form of a wire name (no escaping: names are stored as received, lowercased).
/// REQ: OBS-003 (review 04-05) — the key level 1's names are hashed with: one per cluster
/// (the primary's, replicated), so a guessed name can't be checked against a log without it.
static PRIVACY_KEY: std::sync::RwLock<Option<[u8; 32]>> = std::sync::RwLock::new(None);

/// Sets the key [`hidden_name`] uses from now on.
pub fn set_privacy_key(key: [u8; 32]) {
    *PRIVACY_KEY
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(key);
}

/// Privacy level 1+: the name is replaced by a one-label hash, so the same name still groups
/// together but can't be read (`spec/06` §4 privacy levels). Keyed with the cluster's key
/// once it's set ([`set_privacy_key`]).
pub fn hidden_name(name: &[u8]) -> Box<[u8]> {
    let key = *PRIVACY_KEY
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    hidden_name_with(key.as_ref(), name)
}

/// [`hidden_name`] with an explicit key (`None`: the unkeyed hash of older builds).
pub fn hidden_name_with(key: Option<&[u8; 32]>, name: &[u8]) -> Box<[u8]> {
    let h = key.map_or_else(|| blake3::hash(name), |k| blake3::keyed_hash(k, name));
    let mut label = String::from("h");
    for b in &h.as_bytes()[..8] {
        let _ = write!(label, "{b:02x}");
    }
    let mut wire = Vec::with_capacity(label.len() + 2);
    wire.push(u8::try_from(label.len()).unwrap_or(0));
    wire.extend_from_slice(label.as_bytes());
    wire.push(0);
    wire.into()
}

/// REQ: OBS-003, OBS-009 (`spec/06` §4 and §7.1, review 04-04) — `r` as the analytics may
/// keep it at privacy level `level`: the name hashed as the query log stores it at 1 and
/// above, and no client address at 2 and above. Upstream events carry neither.
pub fn private(r: &Record, level: u8) -> Record {
    match r {
        Record::Query(e, name, answer) if level >= 1 => {
            let mut e = *e;
            if level >= 2 {
                e.client_ip = [0; 16];
                e.client_ref = 0;
            }
            // REQ: OBS-902 (ADR-1122 section 2) — the analytics keep the answer as they keep the
            // name: the map cuts prefixes from it and never shows it whole at level 1 and above.
            Record::Query(e, Name::from_wire(&hidden_name(name.as_wire())), *answer)
        }
        other => *other,
    }
}

/// REQ: OBS-017 (T11.6, ADR-110) — the trace ID of one query: its start time (8 bytes,
/// big-endian microseconds) and 8 bytes of a hash, keyed like [`hidden_name`], of the query
/// as the query log returns it (`client`, `qtype`, and `name` as text, after the privacy
/// level). So the ID found in an exemplar or a trace leads to the query-log row (search that
/// microsecond, keep the row whose fields give the same ID), and the key keeps a guessed
/// name from being confirmed against an ID.
pub fn trace_id(ts_us: u64, client: &str, qtype: &str, name: &str) -> [u8; 16] {
    let key = *PRIVACY_KEY
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    trace_id_with(key.as_ref(), ts_us, client, qtype, name)
}

/// [`trace_id`] with an explicit key (`None`: unkeyed).
pub fn trace_id_with(
    key: Option<&[u8; 32]>,
    ts_us: u64,
    client: &str,
    qtype: &str,
    name: &str,
) -> [u8; 16] {
    let mut h = key.map_or_else(blake3::Hasher::new, blake3::Hasher::new_keyed);
    // The time too, so two IDs of the same device and name can't be linked by their hash.
    h.update(&ts_us.to_le_bytes());
    // Lengths keep the fields apart.
    for part in [client, qtype, name] {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part.as_bytes());
    }
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&ts_us.to_be_bytes());
    id[8..].copy_from_slice(&h.finalize().as_bytes()[..8]);
    id
}

/// The trace ID as 32 lowercase hex digits (W3C Trace Context, OTLP JSON).
pub fn trace_hex(id: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for b in id {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// A trace ID from 32 hex digits; `None` for anything else (or the all-zero ID).
pub fn parse_trace(hex: &str) -> Option<[u8; 16]> {
    let hex = hex.trim();
    if hex.len() != 32 {
        return None;
    }
    let mut id = [0u8; 16];
    for (i, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    (id != [0; 16]).then_some(id)
}

/// When the query a trace ID names started (microseconds since the Unix epoch).
pub fn trace_time_us(id: &[u8; 16]) -> u64 {
    let mut ts = [0u8; 8];
    ts.copy_from_slice(&id[..8]);
    u64::from_be_bytes(ts)
}

pub fn dotted(wire: &[u8]) -> String {
    let mut out = String::new();
    let mut pos = 0;
    while let Some(&len) = wire.get(pos) {
        let len = usize::from(len);
        if len == 0 {
            break;
        }
        let Some(label) = wire.get(pos + 1..pos + 1 + len) else {
            break;
        };
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(label));
        pos += 1 + len;
    }
    if out.is_empty() && !wire.is_empty() {
        out.push('.');
    }
    out
}

/// Length of the valid wire name at the start of `src` (including the root byte), or 0.
fn name_len(src: &[u8]) -> usize {
    let mut pos = 0;
    loop {
        let Some(&len) = src.get(pos) else {
            return 0;
        };
        let len = usize::from(len);
        if len == 0 {
            return pos + 1;
        }
        // Compression pointers can't appear in a question we accepted; anything else is junk.
        if len > 63 || pos + 1 + len + 1 > MAX_NAME {
            return 0;
        }
        pos += 1 + len;
    }
}

/// The question's qname and qclass in a raw DNS message (empty name if malformed).
pub fn question(msg: &[u8]) -> (&[u8], u16) {
    let Some(q) = msg.get(12..) else {
        return (&[], 0);
    };
    let n = name_len(q);
    let class = q
        .get(n + 2..n + 4)
        .map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
    (&q[..n], if n == 0 { 0 } else { class })
}

/// The bits of a record's client field that hold `client_ref`; `numbered` has those above.
const REF_BITS: u32 = 17;

/// Encodes a query record into `buf`, lowercasing `name`, with the answer address (`answer`: 4 or
/// 16 bytes, else none) after it. Returns the record length.
pub fn encode_query(
    ev: &QueryEvent,
    name: &[u8],
    answer: &[u8],
    buf: &mut [u8; MAX_RECORD],
) -> usize {
    let n = name_len(name);
    let tag = match answer.len() {
        l @ (4 | 16) => l,
        _ => 0,
    };
    let len = QUERY_HEADER + n + tag;
    let mut w = Writer { buf, pos: 0 };
    w.u16(u16::try_from(len).unwrap_or(u16::MAX));
    w.u8(KIND_QUERY);
    w.u64(ev.ts_us);
    w.bytes(&ev.client_ip);
    // REQ: NFR-001 — a client index has 16 bits, so its place (from 1) leaves 15 free: the number
    // of the configuration goes there and the record stays as long as it was.
    w.u32(ev.client_ref | u32::from(ev.numbered) << REF_BITS);
    w.u16(ev.group);
    w.u16(ev.qtype);
    w.u16(ev.qclass);
    w.u8(ev.rcode.unwrap_or(u8::MAX));
    w.u8(ev.status as u8);
    w.u8(ev.proto as u8);
    w.u16(ev.flags);
    let (list, kind) = ev.rule.map_or((0, 0), |r| {
        (r.list, r.kind as u8 | if r.allow { 0x80 } else { 0 })
    });
    w.u16(list);
    w.u8(kind);
    w.u16(ev.upstream);
    w.u8(ev.attempts);
    w.u32(ev.t_total_us);
    w.u32(ev.t_upstream_us);
    w.u16(ev.resp_size);
    w.u16(ev.answers);
    w.u8(u8::try_from(n).unwrap_or(0));
    w.u8(u8::try_from(tag).unwrap_or(0));
    debug_assert_eq!(w.pos, QUERY_HEADER);
    for (d, s) in w.buf[QUERY_HEADER..QUERY_HEADER + n]
        .iter_mut()
        .zip(&name[..n])
    {
        *d = s.to_ascii_lowercase();
    }
    // The address: four bytes, and eight more for an IPv6 one (fixed-size copies, no call to
    // `memcpy`, and two branches for an IPv4 answer on the query path).
    if let Some((head, rest)) = answer.split_first_chunk::<4>().filter(|_| tag != 0) {
        let at = QUERY_HEADER + n;
        w.buf[at..at + 4].copy_from_slice(head);
        if tag == 16 {
            w.buf[at + 4..at + 16].copy_from_slice(rest);
        }
    }
    len
}

/// Encodes an upstream record into `buf`. Returns the record length.
pub fn encode_upstream(ev: &UpstreamEvent, buf: &mut [u8; MAX_RECORD]) -> usize {
    let mut w = Writer { buf, pos: 0 };
    w.u16(u16::try_from(UPSTREAM_LEN).unwrap_or(0));
    w.u8(KIND_UPSTREAM);
    w.u64(ev.ts_us);
    w.u16(ev.numbered);
    w.u16(ev.upstream);
    w.u32(ev.latency_us);
    w.u8(u8::from(ev.ok));
    w.u8(ev.attempts);
    debug_assert_eq!(w.pos, UPSTREAM_LEN);
    UPSTREAM_LEN
}

/// Length of the record at the start of `buf`, if its length prefix is complete and sane.
pub(crate) fn record_len(buf: &[u8]) -> Option<usize> {
    let len = usize::from(u16::from_le_bytes([*buf.first()?, *buf.get(1)?]));
    (3..=MAX_RECORD).contains(&len).then_some(len)
}

/// Decodes one complete record (`buf` is exactly one record).
pub(crate) fn decode(buf: &[u8]) -> Option<Record> {
    let mut r = Reader { buf, pos: 2 };
    match r.u8()? {
        KIND_QUERY => {
            let ts_us = r.u64()?;
            let client_ip: [u8; 16] = r.bytes(16)?.try_into().ok()?;
            let place = r.u32()?;
            let client_ref = place & ((1 << REF_BITS) - 1);
            let numbered = (place >> REF_BITS) as u16;
            let group = r.u16()?;
            let qtype = r.u16()?;
            let qclass = r.u16()?;
            let rcode = r.u8()?;
            let status = Status::from_u8(r.u8()?)?;
            let proto = Proto::from_u8(r.u8()?)?;
            let flags = r.u16()?;
            let list = r.u16()?;
            let kind = r.u8()?;
            let rule = RuleKind::from_u8(kind & 0x7F).map(|k| Rule {
                list,
                kind: k,
                allow: kind & 0x80 != 0,
            });
            let upstream = r.u16()?;
            let attempts = r.u8()?;
            let t_total_us = r.u32()?;
            let t_upstream_us = r.u32()?;
            let resp_size = r.u16()?;
            let answers = r.u16()?;
            let n = usize::from(r.u8()?);
            let tag = usize::from(r.u8()?);
            if tag != 0 && tag != 4 && tag != 16 {
                return None;
            }
            let wire = r.bytes(n)?;
            // REQ: OBS-902, OBS-901 — a fixed-size copy by tag (no variable-length `memcpy`
            // on the aggregator's decode, which every event passes, the sampler on or off).
            let answer = match tag {
                0 => Answer::NONE,
                4 => Answer::v4(r.bytes(4)?.try_into().ok()?),
                _ => Answer::v6(r.bytes(16)?.try_into().ok()?),
            };
            let mut name = Name::default();
            name.bytes[..n].copy_from_slice(wire);
            name.len = u8::try_from(n).ok()?;
            Some(Record::Query(
                QueryEvent {
                    ts_us,
                    client_ip,
                    client_ref,
                    numbered,
                    group,
                    qtype,
                    qclass,
                    rcode: (rcode != u8::MAX).then_some(rcode),
                    status,
                    proto,
                    flags,
                    rule,
                    upstream,
                    attempts,
                    t_total_us,
                    t_upstream_us,
                    resp_size,
                    answers,
                },
                name,
                answer,
            ))
        }
        KIND_UPSTREAM => Some(Record::Upstream(UpstreamEvent {
            ts_us: r.u64()?,
            numbered: r.u16()?,
            upstream: r.u16()?,
            latency_us: r.u32()?,
            ok: r.u8()? != 0,
            attempts: r.u8()?,
        })),
        _ => None,
    }
}

struct Writer<'a> {
    buf: &'a mut [u8; MAX_RECORD],
    pos: usize,
}

impl Writer<'_> {
    fn bytes(&mut self, b: &[u8]) {
        self.buf[self.pos..self.pos + b.len()].copy_from_slice(b);
        self.pos += b.len();
    }
    fn u8(&mut self, v: u8) {
        self.bytes(&[v]);
    }
    fn u16(&mut self, v: u16) {
        self.bytes(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.bytes(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.bytes(&v.to_le_bytes());
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let b = self.buf.get(self.pos..self.pos + n)?;
        self.pos += n;
        Some(b)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.bytes(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.bytes(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.bytes(8)?.try_into().ok()?))
    }
}
