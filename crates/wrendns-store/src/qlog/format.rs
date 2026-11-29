//! Segment file format (`spec/06` §4, ADR-027). Little-endian throughout.
//!
//! ```text
//! segment  = header(32) block* [footer]
//! header   = "VQLG" version:u16 node:u16 hour:u64 part:u32 reserved[12]
//! block    = block_header(block_header_len(version)) body(body_len)
//! body     = frame*   ; one zstd frame per section, back to back:
//!                     ; name dictionary delta, client dictionary delta, the columns of
//!                     ; version 1, then (version 2) the AnswerId column and the answer
//!                     ; dictionary delta
//! ```
//!
//! Version 2 (ADR-1122 section 2) adds the destination address of an A or AAAA lookup: an
//! answer dictionary (16-byte v4-mapped addresses, as the client dictionary), an `AnswerId`
//! column (`id + 1`, 0 for none) and the address's key in the block bloom. Its block header has
//! `new_answers` after `new_clients` and two more sections at the end of the table; a reader
//! takes both versions, and a version 1 segment has no answers. The old sections keep their
//! places, so a version 1 reader's section arithmetic is a prefix of version 2's.
//!
//! ```text
//! footer   = (offset:u64 block_header)* name_filter
//!            index_offset:u64 count:u32 filter_len:u32 "VQFT"
//! ```
//!
//! A block header carries everything search needs to prune (time range, status/RCODE masks,
//! max latency, a bloom over name and client keys) and a table of every section's length and
//! xxh3 checksum, so a search reads and verifies only the sections it needs: one column
//! of a block is one positional read. A segment without a footer (still being written, or
//! cut short by a crash) is read by walking block headers; the footer is only a faster path
//! to the same headers.

/// Segment magic and version.
pub const SEGMENT_MAGIC: &[u8; 4] = b"VQLG";
/// The version this build writes (ADR-1122 section 2); [`VERSION_1`] is still read, and is written
/// by a node in ship mode until its target reads version 2.
pub const VERSION: u16 = 2;
/// The first version: no answer dictionary and no `AnswerId` column.
pub const VERSION_1: u16 = 1;
pub const HEADER_LEN: usize = 32;
const BLOCK_MAGIC: &[u8; 4] = b"VQBK";
const FOOTER_MAGIC: &[u8; 4] = b"VQFT";
/// Bloom filter bits per block of version 1 (1 KiB).
pub const BLOOM_BITS_V1: usize = 8192;
/// Bloom filter bits per block of version 2 (2 KiB, ADR-1122 section 6): the block holds the answer
/// keys as well as the name and client keys, so it has twice the bits to keep its false-positive
/// rate where version 1's was.
pub const BLOOM_BITS: usize = 16384;
const BLOOM_BYTES_V1: usize = BLOOM_BITS_V1 / 8;
const BLOOM_BYTES: usize = BLOOM_BITS / 8;

/// The block bloom's size in bytes in a segment of `version`.
pub const fn bloom_bytes(version: u16) -> usize {
    if version >= VERSION {
        BLOOM_BYTES
    } else {
        BLOOM_BYTES_V1
    }
}
/// Rows per block at most (`spec/06` §4).
pub const MAX_ROWS: usize = 8192;
/// Largest body a reader accepts (guards against corrupt lengths before allocating).
pub const MAX_BODY: usize = 64 << 20;

/// The columns, in body order after the two dictionary sections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Col {
    /// `ts_us - min_ts`, varint.
    Ts,
    NameId,
    ClientId,
    ClientRef,
    Group,
    Qtype,
    Qclass,
    /// u8; 0xFF = no response.
    Rcode,
    /// u8.
    Status,
    /// u8.
    Proto,
    Flags,
    /// `list + 1`, 0 = no rule.
    RuleList,
    /// u8: kind | allow << 7.
    RuleKind,
    Upstream,
    /// u8.
    Attempts,
    TotalUs,
    UpstreamUs,
    RespSize,
    Answers,
    /// Version 2: `answer id + 1` (varint), 0 = no address recorded.
    AnswerId,
}

/// The columns of version 1.
pub const COLUMNS_V1: [Col; 19] = [
    Col::Ts,
    Col::NameId,
    Col::ClientId,
    Col::ClientRef,
    Col::Group,
    Col::Qtype,
    Col::Qclass,
    Col::Rcode,
    Col::Status,
    Col::Proto,
    Col::Flags,
    Col::RuleList,
    Col::RuleKind,
    Col::Upstream,
    Col::Attempts,
    Col::TotalUs,
    Col::UpstreamUs,
    Col::RespSize,
    Col::Answers,
];

/// The columns of version 2: those of version 1, then `AnswerId`.
pub const COLUMNS: [Col; 20] = [
    Col::Ts,
    Col::NameId,
    Col::ClientId,
    Col::ClientRef,
    Col::Group,
    Col::Qtype,
    Col::Qclass,
    Col::Rcode,
    Col::Status,
    Col::Proto,
    Col::Flags,
    Col::RuleList,
    Col::RuleKind,
    Col::Upstream,
    Col::Attempts,
    Col::TotalUs,
    Col::UpstreamUs,
    Col::RespSize,
    Col::Answers,
    Col::AnswerId,
];

/// The columns a segment of `version` holds.
pub fn columns(version: u16) -> &'static [Col] {
    if version >= VERSION {
        &COLUMNS
    } else {
        &COLUMNS_V1
    }
}

impl Col {
    /// One byte per row (no varint).
    pub const fn is_byte(self) -> bool {
        matches!(
            self,
            Self::Rcode | Self::Status | Self::Proto | Self::RuleKind | Self::Attempts
        )
    }

    /// Section index in the body.
    pub const fn section(self) -> usize {
        DICT_SECTIONS + self as usize
    }
}

/// Sections before the columns (name and client dictionary deltas).
pub const DICT_SECTIONS: usize = 2;
/// Sections of a version 1 block.
pub const SECTIONS_V1: usize = DICT_SECTIONS + COLUMNS_V1.len();
/// Sections of a version 2 block: version 1's, the `AnswerId` column (already counted in
/// `COLUMNS`) and the answer dictionary last.
pub const SECTIONS: usize = DICT_SECTIONS + COLUMNS.len() + 1;
/// Where the answer dictionary delta is in a version 2 body.
pub const ANSWER_DICT_SECTION: usize = SECTIONS - 1;

/// Fixed block header size of version 1.
pub const BLOCK_HEADER: usize =
    4 + 4 + 4 + 4 + 4 + 8 + 8 + 4 + 4 + 4 + SECTIONS_V1 * (4 + 8) + BLOOM_BYTES_V1;
/// Fixed block header size of version 2 (`new_answers`, two more sections).
pub const BLOCK_HEADER_V2: usize =
    4 + 4 + 4 + 4 + 4 + 4 + 8 + 8 + 4 + 4 + 4 + SECTIONS * (4 + 8) + BLOOM_BYTES;

/// The block header's size in a segment of `version`.
pub const fn block_header_len(version: u16) -> usize {
    if version >= VERSION {
        BLOCK_HEADER_V2
    } else {
        BLOCK_HEADER
    }
}

/// Sections in a block of `version`.
pub const fn sections_in(version: u16) -> usize {
    if version >= VERSION {
        SECTIONS
    } else {
        SECTIONS_V1
    }
}

/// Offset of the section table inside a block header of `version`.
pub const fn section_table_at(version: u16) -> usize {
    4 + 4 + 4 + 4 + 4 + 8 + 8 + 4 + 4 + 4 + if version >= VERSION { 4 } else { 0 }
}

/// What a block header says about its rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeader {
    /// The segment version it belongs to (decides its layout; not stored in the header).
    pub version: u16,
    pub body_len: u32,
    pub rows: u32,
    /// Dictionary entries this block adds (names, clients, answers).
    pub new_names: u32,
    pub new_clients: u32,
    /// Version 2 only; 0 in version 1.
    pub new_answers: u32,
    pub min_ts: u64,
    pub max_ts: u64,
    /// Bit `s` set if some row has status `s`.
    pub status_mask: u32,
    /// Bit `r` for RCODE `r` (0–15), bit 16 for "other", bit 17 for no response.
    pub rcode_mask: u32,
    pub max_total_us: u32,
    /// Per section: compressed length and xxh3 checksum of the frame. A version 1 block has
    /// [`SECTIONS_V1`] of them (the rest stay empty).
    pub sections: [(u32, [u8; 8]); SECTIONS],
    /// [`bloom_bytes`] of `version` bytes.
    pub bloom: Box<[u8]>,
}

impl BlockHeader {
    pub fn empty(version: u16) -> Self {
        Self {
            version,
            body_len: 0,
            rows: 0,
            new_names: 0,
            new_clients: 0,
            new_answers: 0,
            min_ts: u64::MAX,
            max_ts: 0,
            status_mask: 0,
            rcode_mask: 0,
            max_total_us: 0,
            sections: [(0, [0; 8]); SECTIONS],
            bloom: vec![0; bloom_bytes(version)].into_boxed_slice(),
        }
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(BLOCK_MAGIC);
        out.extend_from_slice(&self.body_len.to_le_bytes());
        out.extend_from_slice(&self.rows.to_le_bytes());
        out.extend_from_slice(&self.new_names.to_le_bytes());
        out.extend_from_slice(&self.new_clients.to_le_bytes());
        if self.version >= VERSION {
            out.extend_from_slice(&self.new_answers.to_le_bytes());
        }
        out.extend_from_slice(&self.min_ts.to_le_bytes());
        out.extend_from_slice(&self.max_ts.to_le_bytes());
        out.extend_from_slice(&self.status_mask.to_le_bytes());
        out.extend_from_slice(&self.rcode_mask.to_le_bytes());
        out.extend_from_slice(&self.max_total_us.to_le_bytes());
        for (len, sum) in &self.sections[..sections_in(self.version)] {
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(sum);
        }
        out.extend_from_slice(&self.bloom[..]);
    }

    /// Parses a block header of a segment of `version`.
    pub fn read(b: &[u8], version: u16) -> Option<Self> {
        let mut r = Reader::new(b);
        if r.take(4)? != BLOCK_MAGIC {
            return None;
        }
        let mut h = Self::empty(version);
        h.body_len = r.u32()?;
        h.rows = r.u32()?;
        h.new_names = r.u32()?;
        h.new_clients = r.u32()?;
        if version >= VERSION {
            h.new_answers = r.u32()?;
        }
        h.min_ts = r.u64()?;
        h.max_ts = r.u64()?;
        h.status_mask = r.u32()?;
        h.rcode_mask = r.u32()?;
        h.max_total_us = r.u32()?;
        for s in &mut h.sections[..sections_in(version)] {
            *s = (r.u32()?, r.take(8)?.try_into().ok()?);
        }
        h.bloom = r.take(bloom_bytes(version))?.to_vec().into_boxed_slice();
        let total: u64 = h.sections.iter().map(|(l, _)| u64::from(*l)).sum();
        let sane = usize::try_from(h.body_len).is_ok_and(|n| n <= MAX_BODY)
            && total == u64::from(h.body_len)
            && usize::try_from(h.rows).is_ok_and(|n| n <= MAX_ROWS)
            && h.new_names <= h.rows
            && h.new_clients <= h.rows
            && h.new_answers <= h.rows;
        sane.then_some(h)
    }

    /// Byte range of section `k` within the body.
    pub fn section_range(&self, k: usize) -> std::ops::Range<usize> {
        let start: usize = self.sections[..k].iter().map(|(l, _)| *l as usize).sum();
        start..start + self.sections[k].0 as usize
    }

    /// Sets the bloom bits for a key: [`name_key`], [`client_key`] or [`answer_key`]. Keys are
    /// content hashes, not dictionary IDs, so a search can rule a block out before reading any
    /// dictionary.
    pub fn bloom_insert(&mut self, key: u64) {
        for bit in bloom_bits(key, self.bloom.len() * 8) {
            self.bloom[bit / 8] |= 1 << (bit % 8);
        }
    }

    pub fn bloom_may_contain(&self, key: u64) -> bool {
        bloom_bits(key, self.bloom.len() * 8)
            .iter()
            .all(|&bit| self.bloom[bit / 8] & (1 << (bit % 8)) != 0)
    }
}

/// Bloom key of a (lowercase, wire-format) name.
pub fn name_key(wire: &[u8]) -> u64 {
    xxhash_rust::xxh3::xxh3_64_with_seed(wire, 0x6E61_6D65)
}

/// Bloom key of a client address.
pub fn client_key(ip: &[u8; 16]) -> u64 {
    xxhash_rust::xxh3::xxh3_64_with_seed(ip, 0x6970_6970)
}

/// Bloom key of an answer address (v4-mapped, as the client's).
pub fn answer_key(ip: &[u8; 16]) -> u64 {
    xxhash_rust::xxh3::xxh3_64_with_seed(ip, 0x616E_7377)
}

/// Three bit positions from a key (re-mixed, so name and client keys spread alike) in a bloom of
/// `bits` bits (a power of two, at most 2^21 so the three 21-bit windows are independent).
fn bloom_bits(key: u64, bits: usize) -> [usize; 3] {
    let mut z = key;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    let m = bits as u64 - 1;
    #[allow(clippy::cast_possible_truncation)] // masked to at most 14 bits
    [
        (z & m) as usize,
        ((z >> 21) & m) as usize,
        ((z >> 42) & m) as usize,
    ]
}

/// Segment header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentHeader {
    /// [`VERSION`] or [`VERSION_1`].
    pub version: u16,
    pub node: u16,
    /// Hours since the Unix epoch.
    pub hour: u64,
    pub part: u32,
}

impl SegmentHeader {
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(SEGMENT_MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.node.to_le_bytes());
        out.extend_from_slice(&self.hour.to_le_bytes());
        out.extend_from_slice(&self.part.to_le_bytes());
        out.extend_from_slice(&[0; 12]);
    }

    pub fn read(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        if r.take(4)? != SEGMENT_MAGIC {
            return None;
        }
        let version = r.u16()?;
        if version != VERSION && version != VERSION_1 {
            return None;
        }
        Some(Self {
            version,
            node: r.u16()?,
            hour: r.u64()?,
            part: r.u32()?,
        })
    }
}

/// Footer: the block headers with their offsets (one sequential read), then the segment's
/// name filter, then the trailer.
pub fn write_footer(
    index: &[(u64, BlockHeader)],
    names: &NameFilter,
    out: &mut Vec<u8>,
    index_offset: u64,
) {
    for (off, h) in index {
        out.extend_from_slice(&off.to_le_bytes());
        h.write(out);
    }
    let before = out.len();
    names.write(out);
    let filter_len = out.len() - before;
    out.extend_from_slice(&index_offset.to_le_bytes());
    out.extend_from_slice(&u32::try_from(index.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(&u32::try_from(filter_len).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(FOOTER_MAGIC);
}

/// Trailer length.
pub const TRAILER: usize = 20;

/// The trailer at the end of a finished segment: (index offset, block count, filter length).
pub fn read_trailer(tail: &[u8]) -> Option<(u64, u32, u32)> {
    let t = tail.get(tail.len().checked_sub(TRAILER)?..)?;
    let mut r = Reader::new(t);
    let off = r.u64()?;
    let count = r.u32()?;
    let filter = r.u32()?;
    (r.take(4)? == FOOTER_MAGIC).then_some((off, count, filter))
}

/// Every name in a finished segment, as a bloom filter (~10 bits and 7 probes per name,
/// ~0.8% false positives). The block blooms are 1 KiB each, which is too small to rule out
/// a name in blocks holding thousands of distinct names; this one lets an exact-name search
/// skip a whole segment after one small read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameFilter {
    words: Vec<u64>,
}

/// Largest filter a reader accepts (8 Mi bits; a segment part has at most 64 Ki names).
const MAX_FILTER_WORDS: usize = 1 << 17;
const FILTER_PROBES: u64 = 7;

impl NameFilter {
    pub fn build(keys: &[u64]) -> Self {
        let bits = (keys.len() * 10).next_power_of_two().max(1024);
        let mut f = Self {
            words: vec![0; bits / 64],
        };
        for &k in keys {
            for bit in f.probes(k) {
                f.words[bit / 64] |= 1 << (bit % 64);
            }
        }
        f
    }

    fn probes(&self, key: u64) -> impl Iterator<Item = usize> + use<> {
        let mask = (self.words.len() * 64 - 1) as u64;
        let h2 = key.rotate_left(32) | 1;
        #[allow(clippy::cast_possible_truncation)] // masked below the filter size
        (0..FILTER_PROBES).map(move |i| (key.wrapping_add(i.wrapping_mul(h2)) & mask) as usize)
    }

    pub fn may_contain(&self, key: u64) -> bool {
        self.probes(key)
            .all(|bit| self.words[bit / 64] & (1 << (bit % 64)) != 0)
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        for w in &self.words {
            out.extend_from_slice(&w.to_le_bytes());
        }
    }

    pub fn read(b: &[u8]) -> Option<Self> {
        let n = b.len() / 8;
        if !b.len().is_multiple_of(8)
            || !n.is_power_of_two()
            || !(16..=MAX_FILTER_WORDS).contains(&n)
        {
            return None;
        }
        Some(Self {
            words: b
                .as_chunks::<8>()
                .0
                .iter()
                .map(|c| u64::from_le_bytes(*c))
                .collect(),
        })
    }
}

/// Size of one footer index entry in a segment of `version`.
pub const fn index_entry_len(version: u16) -> usize {
    8 + block_header_len(version)
}

/// Checksum of a section frame: xxh3-64. It only detects corruption (nothing here is
/// content-addressed), and BLAKE3 over every section was a measurable share of a 30-day
/// search on a Pi.
pub fn checksum(frame: &[u8]) -> [u8; 8] {
    xxhash_rust::xxh3::xxh3_64_with_seed(frame, 0x716C_6F67).to_le_bytes()
}

/// Recomputes every section checksum in a segment, in place (block headers only; a
/// footer, if any, keeps the old sums and is then ignored by readers as inconsistent). For
/// the fuzzer: lets mutations reach decoding instead of stopping at a checksum.
pub fn repair_checksums(seg: &mut [u8]) {
    let Some(version) = SegmentHeader::read(seg).map(|h| h.version) else {
        return;
    };
    let hl = block_header_len(version);
    let mut off = HEADER_LEN;
    while let Some(h) = seg
        .get(off..off + hl)
        .and_then(|b| BlockHeader::read(b, version))
    {
        let start = off + hl;
        let end = start + h.body_len as usize;
        if end > seg.len() {
            return;
        }
        for k in 0..sections_in(version) {
            let r = h.section_range(k);
            let sum = checksum(&seg[start + r.start..start + r.end]);
            let at = off + section_table_at(version) + k * 12 + 4;
            seg[at..at + 8].copy_from_slice(&sum);
        }
        off = end;
    }
}

pub fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        #[allow(clippy::cast_possible_truncation)] // low 7 bits
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    #[allow(clippy::cast_possible_truncation)] // < 0x80
    out.push(v as u8);
}

/// Little-endian cursor over a byte slice; every read is bounds-checked.
#[derive(Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let b = self.buf.get(self.pos..self.pos.checked_add(n)?)?;
        self.pos += n;
        Some(b)
    }
    pub fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }
    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    pub fn varint(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.u8()?;
            v |= u64::from(b & 0x7F) << shift;
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
}

/// Decompresses one section, refusing outputs over `limit` bytes.
pub fn inflate(frame: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    inflate_into(frame, limit, &mut out)?;
    Some(out)
}

/// Decompresses one section onto the end of `out` (one bulk call when the frame records its
/// size, as ours do), refusing more than `limit` new bytes. Returns the bytes added.
pub fn inflate_into(frame: &[u8], limit: usize, out: &mut Vec<u8>) -> Option<usize> {
    let start = out.len();
    if let Ok(Some(n)) = zstd::zstd_safe::get_frame_content_size(frame)
        && let Ok(n) = usize::try_from(n)
        && n <= limit
    {
        out.resize(start + n, 0);
        // One decompression context per thread: creating one per section cost more than
        // the decompression itself in a 30-day search.
        let got = DCTX.with(|d| {
            let mut d = d.try_borrow_mut().ok()?;
            let d = d.as_mut()?;
            d.decompress_to_buffer(frame, &mut out[start..]).ok()
        });
        if got == Some(n) {
            return Some(n);
        }
        out.truncate(start);
        return None;
    }
    let s = stream_inflate(frame, limit)?;
    out.extend_from_slice(&s);
    Some(s.len())
}

thread_local! {
    static DCTX: std::cell::RefCell<Option<zstd::bulk::Decompressor<'static>>> =
        std::cell::RefCell::new(zstd::bulk::Decompressor::new().ok());
}

/// Streaming fallback for frames without a recorded size.
fn stream_inflate(frame: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut d = zstd::stream::read::Decoder::new(frame).ok()?;
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = std::io::Read::read(&mut d, &mut buf).ok()?;
        if n == 0 {
            return Some(out);
        }
        if out.len() + n > limit {
            return None;
        }
        out.extend_from_slice(&buf[..n]);
    }
}

/// Compresses one section (level 3, `spec/06` §4).
pub fn deflate(raw: &[u8]) -> std::io::Result<Vec<u8>> {
    zstd::bulk::compress(raw, 3)
}
