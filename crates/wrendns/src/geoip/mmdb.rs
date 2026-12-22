// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-902, NFR-003, NFR-001 (T26.10, ADR-1122 sections 3 and 4, design `docs/design/geoip-full.md`
//! section 2) - the project's own positional reader of the `MaxMind` DB format (version 2).
//!
//! The file is untrusted (downloaded, or later uploaded): every offset, size, pointer and depth is
//! checked before it is used, nothing recurses past a fixed depth, nothing allocates by a size
//! the file names, and there is no `unsafe` and no memory map. A lookup reads by position
//! (`pread`) through a [`Pages`] set of at most 64 pages of 4 KiB that lives for one request, so
//! the file is never on the heap and the resident set does not grow with it.
//!
//! This file uses the standard library only: the fuzz target includes it by path
//! (`fuzz/fuzz_targets/mmdb.rs`), so it runs the code the node runs.
//!
//! What was checked against the format (section 1 of the task; the points where this file's
//! reading is the conservative one are noted in `docs/design/geoip-full.md` section 2):
//! - the metadata follows the last `\xAB\xCD\xEFMaxMind.com` in the final 128 KiB of the file;
//! - the tree is `node_count * record_size / 4` bytes (6, 7 or 8 bytes a node); with 28-bit records
//!   the middle byte of a node holds the top 4 bits of both records (high nibble: the left one);
//! - a record below `node_count` is a node, equal to it is "no data", above it points to
//!   `value - node_count - 16` in the data section (a value in `(node_count, node_count + 16)` is
//!   invalid); the data section starts `16` zero bytes after the tree;
//! - pointers: 11, 19, 27 or 32 bits, with the bases 0, 2048, 526336 and 0, relative to the start of
//!   the data section (the metadata's own pointers: relative to the start of the metadata);
//! - sizes: below 29 the size, 29 adds a byte to 29, 30 two bytes to 285, 31 three bytes to 65821;
//! - types: 1 pointer, 2 string, 3 double, 4 bytes, 5 uint16, 6 uint32, 7 map; the extended byte
//!   adds 7 (8 int32, 9 uint64, 10 uint128, 11 array, 12 data cache container, 13 end marker,
//!   14 boolean, 15 float); 12 and 13 are refused.

use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// The bytes before the metadata map.
pub(crate) const MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";
/// The metadata is searched for in the last 128 KiB (the format's own limit for it).
const META_WINDOW: u64 = 128 * 1024;
/// One page of a request's page set.
pub(crate) const PAGE: usize = 4096;
/// Pages a request keeps: 256 KiB.
pub(crate) const MAX_PAGES: usize = 64;
/// The time one request may spend looking up (ADR-1122 section 6).
pub(crate) const BUDGET: Duration = Duration::from_millis(250);
/// The deepest nesting of maps and arrays read (a city record is 4 deep).
const MAX_DEPTH: u32 = 8;
/// The most pointers followed to decode one record.
const MAX_POINTERS: u32 = 64;
/// The most entries of a map or elements of an array.
const MAX_ENTRIES: u64 = 512;
/// The longest string kept; a longer one is cut at a character boundary.
const MAX_STR: usize = 256;
/// The longest map key that is compared.
const MAX_KEY: usize = 64;
/// The most items (control bytes) one record's decode may visit, whatever it skips.
const MAX_OPS: u32 = 4096;
/// The separator between the tree and the data section.
const SEPARATOR: u64 = 16;
/// The tree is read in pieces this big at install.
const TREE_PIECE: usize = 64 * 1024;
/// Addresses whose records the install pass decodes: both families, the edges and some that are
/// in every real database.
const PROBES: [&str; 6] = [
    "0.0.0.0",
    "1.1.1.1",
    "8.8.8.8",
    "255.255.255.255",
    "2001:4860:4860::8888",
    "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
];
/// The next database's id (page sets are bound to one).
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Why a file or a lookup was refused. A lookup that fails gives "no location" for that address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    /// No metadata marker in the last 128 KiB.
    NoMarker,
    /// The metadata does not decode, or lacks a key, or a value is out of range.
    BadMetadata,
    /// `record_size` is not 24, 28 or 32.
    BadRecordSize,
    /// `ip_version` is not 4 or 6, or the major version is not 2.
    BadVersion,
    /// The tree (with its separator) does not fit before the metadata.
    TreeOutOfBounds,
    /// The data section is empty.
    EmptyData,
    /// The file is longer than the limit.
    TooLarge,
    /// A record or pointer points outside the data section, or is in the reserved range.
    BadPointer,
    /// Too many pointers followed (or a pointer to a pointer).
    PointerLoop,
    /// Nested deeper than the reader goes.
    TooDeep,
    /// A map, an array, a record or a size past its limit.
    TooBig,
    /// A string that is not UTF-8.
    BadUtf8,
    /// A data type the format reserves (12, 13), an unknown one, or a key that is not a string.
    BadType,
    /// A fixed-size type of the wrong size, or a boolean with a size above 1.
    BadSize,
    /// The data runs past its section, or the tree walk ends on a node.
    Corrupt,
    /// The request's time ran out.
    Budget,
    /// The file could not be read.
    Io,
}

impl Error {
    /// A stable word for the status.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::NoMarker => "mmdb_no_marker",
            Self::BadMetadata => "mmdb_bad_metadata",
            Self::BadRecordSize => "mmdb_bad_record_size",
            Self::BadVersion => "mmdb_bad_version",
            Self::TreeOutOfBounds => "mmdb_tree_out_of_bounds",
            Self::EmptyData => "mmdb_empty_data",
            Self::TooLarge => "mmdb_too_large",
            Self::BadPointer => "mmdb_bad_pointer",
            Self::PointerLoop => "mmdb_pointer_loop",
            Self::TooDeep => "mmdb_too_deep",
            Self::TooBig => "mmdb_too_big",
            Self::BadUtf8 => "mmdb_bad_utf8",
            Self::BadType => "mmdb_bad_type",
            Self::BadSize => "mmdb_bad_size",
            Self::Corrupt => "mmdb_corrupt",
            Self::Budget => "budget",
            Self::Io => "mmdb_unreadable",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Reading by position

/// Positional reads of a file, or of bytes in a test.
pub(crate) trait ReadAt: std::fmt::Debug + Send + Sync {
    /// The length of the whole.
    fn len(&self) -> u64;
    /// Reads at `off`, returns the bytes read (0 at the end).
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize>;
}

impl ReadAt for Vec<u8> {
    fn len(&self) -> u64 {
        self.as_slice().len() as u64
    }

    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        let Ok(start) = usize::try_from(off) else {
            return Ok(0);
        };
        let Some(rest) = self.get(start..) else {
            return Ok(0);
        };
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }
}

/// A file read by position.
#[derive(Debug)]
pub(crate) struct FileSource {
    file: File,
    len: u64,
}

impl FileSource {
    pub(crate) fn new(file: File) -> io::Result<Self> {
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }
}

impl ReadAt for FileSource {
    fn len(&self) -> u64 {
        self.len
    }

    #[cfg(unix)]
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        use std::os::unix::fs::FileExt;
        loop {
            match self.file.read_at(buf, off) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }

    #[cfg(windows)]
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        use std::os::windows::fs::FileExt;
        self.file.seek_read(buf, off)
    }
}

/// Reads exactly `buf.len()` bytes at `off`, or fails.
fn read_exact_at(src: &dyn ReadAt, buf: &mut [u8], off: u64) -> Result<(), Error> {
    let mut done = 0usize;
    while done < buf.len() {
        let at = off.checked_add(done as u64).ok_or(Error::Corrupt)?;
        let n = src.read_at(&mut buf[done..], at).map_err(|_| Error::Io)?;
        if n == 0 {
            return Err(Error::Corrupt);
        }
        done += n;
    }
    Ok(())
}

#[derive(Debug)]
struct Slot {
    no: u64,
    len: usize,
    data: Box<[u8; PAGE]>,
}

/// The pages one request has read: at most [`MAX_PAGES`] of [`PAGE`] bytes, so the top of the tree
/// is read once per request and the memory is bounded at 256 KiB; and the request's time.
#[derive(Debug)]
pub(crate) struct Pages {
    slots: Vec<Slot>,
    next: usize,
    deadline: Option<Instant>,
    /// The database the held pages belong to (0: none yet); another database clears the set.
    owner: u64,
    /// Pages read from the file (not served from the set).
    pub(crate) reads: u32,
}

impl Pages {
    /// A set with no time limit.
    pub(crate) fn new() -> Self {
        Self {
            slots: Vec::new(),
            next: 0,
            deadline: None,
            owner: 0,
            reads: 0,
        }
    }

    /// A set that refuses new reads after `budget`.
    pub(crate) fn with_budget(budget: Duration) -> Self {
        let mut p = Self::new();
        p.deadline = Instant::now().checked_add(budget);
        p
    }

    /// The pages held now (the tests and the fuzz target check the bound).
    #[allow(dead_code)]
    pub(crate) fn held(&self) -> usize {
        self.slots.len()
    }

    /// Binds the set to one database: pages are keyed by page number, so a set used with another
    /// file (or after a swap) is emptied first and never answers with the other file's bytes.
    fn bind(&mut self, id: u64) {
        if self.owner != id {
            self.slots.clear();
            self.next = 0;
            self.owner = id;
        }
    }

    fn slot(&mut self, src: &dyn ReadAt, no: u64) -> Result<usize, Error> {
        if let Some(i) = self.slots.iter().position(|s| s.no == no) {
            return Ok(i);
        }
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(Error::Budget);
        }
        let mut data = Box::new([0u8; PAGE]);
        let start = no.checked_mul(PAGE as u64).ok_or(Error::Corrupt)?;
        let mut len = 0usize;
        while len < PAGE {
            let at = start.checked_add(len as u64).ok_or(Error::Corrupt)?;
            let n = src.read_at(&mut data[len..], at).map_err(|_| Error::Io)?;
            if n == 0 {
                break;
            }
            len += n;
        }
        self.reads = self.reads.saturating_add(1);
        let slot = Slot { no, len, data };
        if self.slots.len() < MAX_PAGES {
            self.slots.push(slot);
            Ok(self.slots.len() - 1)
        } else {
            let i = self.next % MAX_PAGES;
            self.next = self.next.wrapping_add(1);
            self.slots[i] = slot;
            Ok(i)
        }
    }

    /// Fills `out` from the file at `off` through the set.
    fn fetch(&mut self, src: &dyn ReadAt, off: u64, out: &mut [u8]) -> Result<(), Error> {
        let mut done = 0usize;
        while done < out.len() {
            let at = off.checked_add(done as u64).ok_or(Error::Corrupt)?;
            let in_page = usize::try_from(at % PAGE as u64).map_err(|_| Error::Corrupt)?;
            let i = self.slot(src, at / PAGE as u64)?;
            let slot = &self.slots[i];
            if in_page >= slot.len {
                return Err(Error::Corrupt);
            }
            let n = (slot.len - in_page).min(out.len() - done);
            out[done..done + n].copy_from_slice(&slot.data[in_page..in_page + n]);
            done += n;
        }
        Ok(())
    }
}

impl Default for Pages {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------------------------
// Data values

/// A string from the file as the node keeps it (ADR-908): control characters (C0, C1, DEL) and
/// invisible or direction-changing format characters dropped, tabs and line breaks turned into a
/// space, the ends trimmed. Applied where the text enters, so no reader sees the file's bytes.
pub(crate) fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\t' | '\n' | '\r' | '\u{2028}' | '\u{2029}' => out.push(' '),
            c if c.is_control() => {}
            // soft hyphen, Arabic letter mark, zero-width and direction marks, embeddings and
            // isolates, word joiners, the byte order mark, interlinear marks and tag characters
            '\u{ad}'
            | '\u{61c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{e0000}'..='\u{e007f}' => {}
            c => out.push(c),
        }
    }
    out.trim().to_owned()
}

/// What a decode keeps of one value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Val {
    Str(String),
    Uint(u64),
    Int(i64),
    Float(f64),
    Bool(bool),
    Map(Vec<(String, Val)>),
    Array(Vec<Val>),
    /// A value of a type that is checked and skipped (bytes, uint128).
    Other,
}

impl Val {
    fn get(&self, key: &str) -> Option<&Val> {
        match self {
            Self::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    fn uint(&self) -> Option<u64> {
        match self {
            Self::Uint(u) => Some(*u),
            Self::Int(i) => u64::try_from(*i).ok(),
            _ => None,
        }
    }

    fn float(&self) -> Option<f64> {
        match self {
            Self::Float(f) if f.is_finite() => Some(*f),
            _ => None,
        }
    }
}

/// Which keys of a map are decoded; the rest are skipped by size.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Want {
    /// Everything (the metadata).
    All,
    /// Only these keys of a map, each with what to keep below it.
    Keys(&'static [(&'static str, Want)]),
    /// The first element of an array, with what to keep of it.
    First(&'static Want),
}

const NAMES_EN: Want = Want::Keys(&[("en", Want::All)]);
const SUBDIVISION: Want = Want::Keys(&[("iso_code", Want::All), ("names", NAMES_EN)]);

/// The keys of the `MaxMind` layout that the node uses (a city file, a country file and a network
/// owner file are all read with the one list: a key a file lacks is absent).
pub(crate) const LOCATION: Want = Want::Keys(&[
    ("country", Want::Keys(&[("iso_code", Want::All)])),
    ("subdivisions", Want::First(&SUBDIVISION)),
    ("city", Want::Keys(&[("names", NAMES_EN)])),
    (
        "location",
        Want::Keys(&[
            ("latitude", Want::All),
            ("longitude", Want::All),
            ("accuracy_radius", Want::All),
        ]),
    ),
    ("autonomous_system_number", Want::All),
    ("autonomous_system_organization", Want::All),
]);

/// What a record says of an address (every field optional: a country file has no city). The
/// located query-log rows and the world view's cities and owners read them (T26.12).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Location {
    pub(crate) country: Option<[u8; 2]>,
    /// Read and tested; no consumer shows it (DB-IP's files have none, ADR-1128 point 6).
    #[allow(dead_code)]
    pub(crate) region_code: Option<String>,
    pub(crate) region: Option<String>,
    pub(crate) city: Option<String>,
    pub(crate) lat: Option<f64>,
    pub(crate) lon: Option<f64>,
    pub(crate) accuracy_km: Option<u32>,
    pub(crate) asn: Option<u32>,
    pub(crate) owner: Option<String>,
}

impl Location {
    fn from_val(v: &Val) -> Self {
        let country = v
            .get("country")
            .and_then(|c| c.get("iso_code"))
            .and_then(Val::str)
            .and_then(|s| {
                let b = s.as_bytes();
                (b.len() == 2 && b.iter().all(u8::is_ascii_alphabetic))
                    .then(|| [b[0].to_ascii_uppercase(), b[1].to_ascii_uppercase()])
            });
        let sub = match v.get("subdivisions") {
            Some(Val::Array(a)) => a.first(),
            _ => None,
        };
        let lat = v
            .get("location")
            .and_then(|l| l.get("latitude"))
            .and_then(Val::float)
            .filter(|x| (-90.0..=90.0).contains(x));
        let lon = v
            .get("location")
            .and_then(|l| l.get("longitude"))
            .and_then(Val::float)
            .filter(|x| (-180.0..=180.0).contains(x));
        // A coordinate is a pair: one without the other places nothing.
        let (lat, lon) = if lat.is_some() && lon.is_some() {
            (lat, lon)
        } else {
            (None, None)
        };
        Self {
            country,
            region_code: sub
                .and_then(|s| s.get("iso_code"))
                .and_then(Val::str)
                .map(str::to_owned),
            region: sub
                .and_then(|s| s.get("names"))
                .and_then(|n| n.get("en"))
                .and_then(Val::str)
                .map(str::to_owned),
            city: v
                .get("city")
                .and_then(|c| c.get("names"))
                .and_then(|n| n.get("en"))
                .and_then(Val::str)
                .map(str::to_owned),
            lat,
            lon,
            accuracy_km: v
                .get("location")
                .and_then(|l| l.get("accuracy_radius"))
                .and_then(Val::uint)
                .and_then(|n| u32::try_from(n).ok()),
            asn: v
                .get("autonomous_system_number")
                .and_then(Val::uint)
                .and_then(|n| u32::try_from(n).ok()),
            owner: v
                .get("autonomous_system_organization")
                .and_then(Val::str)
                .map(str::to_owned),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The decoder

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Pointer(u64),
    Str,
    Double,
    Bytes,
    U16,
    U32,
    Map,
    I32,
    U64,
    U128,
    Array,
    Bool,
    Float,
}

/// One control byte read: the type, the size field and where the payload starts.
#[derive(Debug, Clone, Copy)]
struct Head {
    kind: Kind,
    /// Bytes of payload, entries of a map or array, or (a boolean) its value.
    size: u64,
    /// The position after the header.
    next: u64,
}

/// A region of the file whose pointers are relative to its start: the data section, or the
/// metadata.
struct Dec<'a> {
    src: &'a dyn ReadAt,
    pages: &'a mut Pages,
    base: u64,
    len: u64,
    ops: u32,
    ptrs: u32,
}

impl Dec<'_> {
    fn bytes(&mut self, pos: u64, out: &mut [u8]) -> Result<(), Error> {
        let end = pos.checked_add(out.len() as u64).ok_or(Error::Corrupt)?;
        if end > self.len {
            return Err(Error::Corrupt);
        }
        let at = self.base.checked_add(pos).ok_or(Error::Corrupt)?;
        self.pages.fetch(self.src, at, out)
    }

    fn byte(&mut self, pos: u64) -> Result<u8, Error> {
        let mut b = [0u8; 1];
        self.bytes(pos, &mut b)?;
        Ok(b[0])
    }

    /// `n` (at most 8) big-endian bytes as a number.
    fn be(&mut self, pos: u64, n: usize) -> Result<u64, Error> {
        let mut b = [0u8; 8];
        let tail = b
            .get_mut(8usize.checked_sub(n).ok_or(Error::BadSize)?..)
            .ok_or(Error::BadSize)?;
        self.bytes(pos, tail)?;
        Ok(u64::from_be_bytes(b))
    }

    fn head(&mut self, pos: u64) -> Result<Head, Error> {
        self.ops += 1;
        if self.ops > MAX_OPS {
            return Err(Error::TooBig);
        }
        let b = self.byte(pos)?;
        let t = b >> 5;
        if t == 1 {
            // A pointer: 001SSVVV.
            let ss = usize::from((b >> 3) & 3);
            let vvv = u64::from(b & 7);
            let n = ss + 1;
            let raw = self.be(pos + 1, n)?;
            let target = match ss {
                0 => (vvv << 8) | raw,
                1 => ((vvv << 16) | raw) + 2048,
                2 => ((vvv << 24) | raw) + 526_336,
                _ => raw,
            };
            return Ok(Head {
                kind: Kind::Pointer(target),
                size: 0,
                next: pos + 1 + n as u64,
            });
        }
        let (ty, size_at) = if t == 0 {
            let ext = self.byte(pos + 1)?;
            // The extended byte is the type minus 7: 1 to 8 are the types 8 to 15.
            if ext == 0 || ext > 8 {
                return Err(Error::BadType);
            }
            (7 + ext, pos + 2)
        } else {
            (t, pos + 1)
        };
        let sz = b & 0x1f;
        let (size, next) = match sz {
            0..=28 => (u64::from(sz), size_at),
            29 => (29 + self.be(size_at, 1)?, size_at + 1),
            30 => (285 + self.be(size_at, 2)?, size_at + 2),
            _ => (65_821 + self.be(size_at, 3)?, size_at + 3),
        };
        let kind = match ty {
            2 => Kind::Str,
            3 => Kind::Double,
            4 => Kind::Bytes,
            5 => Kind::U16,
            6 => Kind::U32,
            7 => Kind::Map,
            8 => Kind::I32,
            9 => Kind::U64,
            10 => Kind::U128,
            11 => Kind::Array,
            14 => Kind::Bool,
            15 => Kind::Float,
            // 12 (data cache container) and 13 (end marker) belong to no record.
            _ => return Err(Error::BadType),
        };
        let fits = match kind {
            Kind::Double => size == 8,
            Kind::Float => size == 4,
            Kind::U16 => size <= 2,
            Kind::U32 | Kind::I32 => size <= 4,
            Kind::U64 => size <= 8,
            Kind::U128 => size <= 16,
            Kind::Bool => size <= 1,
            Kind::Map | Kind::Array => {
                if size > MAX_ENTRIES {
                    return Err(Error::TooBig);
                }
                true
            }
            Kind::Str | Kind::Bytes | Kind::Pointer(_) => true,
        };
        if !fits {
            return Err(Error::BadSize);
        }
        // A payload must be inside the region.
        if !matches!(kind, Kind::Map | Kind::Array | Kind::Bool) {
            let end = next.checked_add(size).ok_or(Error::Corrupt)?;
            if end > self.len {
                return Err(Error::Corrupt);
            }
        }
        Ok(Head { kind, size, next })
    }

    /// The position after the value at `pos`; pointers are not followed.
    fn skip(&mut self, pos: u64, depth: u32) -> Result<u64, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        let h = self.head(pos)?;
        match h.kind {
            Kind::Map | Kind::Array => {
                let mut at = h.next;
                let items = if h.kind == Kind::Map {
                    h.size * 2
                } else {
                    h.size
                };
                for _ in 0..items {
                    at = self.skip(at, depth + 1)?;
                }
                Ok(at)
            }
            Kind::Pointer(_) | Kind::Bool => Ok(h.next),
            _ => h.next.checked_add(h.size).ok_or(Error::Corrupt),
        }
    }

    /// A string of `size` bytes at `at`: valid UTF-8, cut to [`MAX_STR`] at a character boundary.
    fn string(&mut self, at: u64, size: u64) -> Result<String, Error> {
        let keep = usize::try_from(size.min(MAX_STR as u64 + 3)).map_err(|_| Error::TooBig)?;
        let mut buf = vec![0u8; keep];
        self.bytes(at, &mut buf)?;
        let whole = size <= MAX_STR as u64;
        let mut s = match String::from_utf8(buf) {
            Ok(s) => s,
            Err(e) => {
                // Only the end of a cut string may stop mid-character.
                let valid = e.utf8_error().valid_up_to();
                if whole || e.utf8_error().error_len().is_some() {
                    return Err(Error::BadUtf8);
                }
                let mut b = e.into_bytes();
                b.truncate(valid);
                String::from_utf8(b).map_err(|_| Error::BadUtf8)?
            }
        };
        if s.len() > MAX_STR {
            let mut k = MAX_STR;
            while !s.is_char_boundary(k) {
                k -= 1;
            }
            s.truncate(k);
        }
        Ok(s)
    }

    /// The value at `pos` (following one pointer) and the position after it.
    fn decode(&mut self, pos: u64, depth: u32, want: &Want) -> Result<(Val, u64), Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        let h = self.head(pos)?;
        if let Kind::Pointer(target) = h.kind {
            self.ptrs += 1;
            if self.ptrs > MAX_POINTERS {
                return Err(Error::PointerLoop);
            }
            if target >= self.len {
                return Err(Error::BadPointer);
            }
            let (v, _) = self.decode_value(target, depth, want)?;
            return Ok((v, h.next));
        }
        self.decode_value_of(h, depth, want)
    }

    /// The value at `pos`, which a pointer pointed to: a pointer there is refused.
    fn decode_value(&mut self, pos: u64, depth: u32, want: &Want) -> Result<(Val, u64), Error> {
        let h = self.head(pos)?;
        if matches!(h.kind, Kind::Pointer(_)) {
            return Err(Error::PointerLoop);
        }
        self.decode_value_of(h, depth, want)
    }

    #[allow(clippy::many_single_char_names)] // a decoder: head, want, key, value, next
    fn decode_value_of(&mut self, h: Head, depth: u32, want: &Want) -> Result<(Val, u64), Error> {
        let end = h.next.checked_add(h.size);
        match h.kind {
            Kind::Pointer(_) => Err(Error::PointerLoop),
            Kind::Str => {
                let s = clean(&self.string(h.next, h.size)?);
                Ok((Val::Str(s), end.ok_or(Error::Corrupt)?))
            }
            Kind::Bytes | Kind::U128 => Ok((Val::Other, end.ok_or(Error::Corrupt)?)),
            Kind::Bool => Ok((Val::Bool(h.size == 1), h.next)),
            Kind::U16 | Kind::U32 | Kind::U64 => {
                let n = usize::try_from(h.size).map_err(|_| Error::BadSize)?;
                let v = self.be(h.next, n)?;
                Ok((Val::Uint(v), end.ok_or(Error::Corrupt)?))
            }
            Kind::I32 => {
                let n = usize::try_from(h.size).map_err(|_| Error::BadSize)?;
                let raw = self.be(h.next, n)?;
                // Four bytes are a signed number; fewer are its low bytes, not negative.
                let v = if n == 4 {
                    i64::from(i32::from_be_bytes(
                        u32::try_from(raw)
                            .map_err(|_| Error::BadSize)?
                            .to_be_bytes(),
                    ))
                } else {
                    i64::try_from(raw).map_err(|_| Error::BadSize)?
                };
                Ok((Val::Int(v), end.ok_or(Error::Corrupt)?))
            }
            Kind::Double => {
                let mut b = [0u8; 8];
                self.bytes(h.next, &mut b)?;
                Ok((Val::Float(f64::from_be_bytes(b)), h.next + 8))
            }
            Kind::Float => {
                let mut b = [0u8; 4];
                self.bytes(h.next, &mut b)?;
                Ok((Val::Float(f64::from(f32::from_be_bytes(b))), h.next + 4))
            }
            Kind::Array => match want {
                Want::All => {
                    let mut at = h.next;
                    let mut out = Vec::new();
                    for _ in 0..h.size {
                        let (v, n) = self.decode(at, depth + 1, &Want::All)?;
                        out.push(v);
                        at = n;
                    }
                    Ok((Val::Array(out), at))
                }
                Want::First(inner) => {
                    let mut at = h.next;
                    let mut out = Vec::new();
                    for i in 0..h.size {
                        if i == 0 {
                            let (v, n) = self.decode(at, depth + 1, inner)?;
                            out.push(v);
                            at = n;
                        } else {
                            at = self.skip(at, depth + 1)?;
                        }
                    }
                    Ok((Val::Array(out), at))
                }
                Want::Keys(_) => {
                    let mut at = h.next;
                    for _ in 0..h.size {
                        at = self.skip(at, depth + 1)?;
                    }
                    Ok((Val::Other, at))
                }
            },
            Kind::Map => {
                let mut at = h.next;
                let mut out = Vec::new();
                for _ in 0..h.size {
                    let (key, after_key) = self.key(at)?;
                    at = after_key;
                    let sub = match want {
                        Want::All => Some(&Want::All),
                        Want::Keys(list) => key
                            .as_deref()
                            .and_then(|k| list.iter().find(|(n, _)| *n == k).map(|(_, w)| w)),
                        Want::First(_) => None,
                    };
                    match (sub, key) {
                        (Some(w), Some(k)) => {
                            let (v, n) = self.decode(at, depth + 1, w)?;
                            out.push((k, v));
                            at = n;
                        }
                        _ => at = self.skip(at, depth + 1)?,
                    }
                }
                Ok((Val::Map(out), at))
            }
        }
    }

    /// A map key: a string, or a pointer to one. `None` for one too long to be a key we use.
    fn key(&mut self, pos: u64) -> Result<(Option<String>, u64), Error> {
        let h = self.head(pos)?;
        match h.kind {
            Kind::Str => {
                let k = self.key_text(h)?;
                Ok((k, h.next + h.size))
            }
            Kind::Pointer(target) => {
                self.ptrs += 1;
                if self.ptrs > MAX_POINTERS {
                    return Err(Error::PointerLoop);
                }
                if target >= self.len {
                    return Err(Error::BadPointer);
                }
                let t = self.head(target)?;
                if t.kind != Kind::Str {
                    return Err(if matches!(t.kind, Kind::Pointer(_)) {
                        Error::PointerLoop
                    } else {
                        Error::BadType
                    });
                }
                Ok((self.key_text(t)?, h.next))
            }
            _ => Err(Error::BadType),
        }
    }

    fn key_text(&mut self, h: Head) -> Result<Option<String>, Error> {
        if h.size > MAX_KEY as u64 {
            return Ok(None);
        }
        Ok(Some(self.string(h.next, h.size)?))
    }
}

// ---------------------------------------------------------------------------------------------
// The database

/// What the metadata says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Meta {
    pub(crate) node_count: u32,
    pub(crate) record_size: u16,
    pub(crate) ip_version: u16,
    pub(crate) database_type: String,
    pub(crate) build_epoch: u64,
    /// `description.en`, or empty.
    pub(crate) description: String,
}

/// Where a walk of the tree ended or goes next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    Node(u32),
    NoData,
    /// An offset into the data section.
    Data(u64),
}

/// An open database: the handle, the metadata and a few numbers; nothing of the file's contents.
#[derive(Debug)]
pub(crate) struct Mmdb {
    src: Box<dyn ReadAt>,
    /// Which database this is, for the page sets.
    id: u64,
    size: u64,
    pub(crate) meta: Meta,
    node_bytes: u64,
    tree_size: u64,
    data_start: u64,
    data_len: u64,
    /// Where an IPv4 address starts in an IPv6 tree (the node after 96 zero bits, or the data or
    /// no-data the walk ended on before that).
    v4: Next,
}

impl Mmdb {
    /// Opens a file by position. `max_size` is the largest file accepted.
    pub(crate) fn open_file(path: &Path, max_size: u64) -> Result<Self, Error> {
        let f = File::open(path).map_err(|_| Error::Io)?;
        let src = FileSource::new(f).map_err(|_| Error::Io)?;
        Self::open(Box::new(src), max_size)
    }

    /// Checks the metadata and the layout; reads the last 128 KiB and a few tree nodes, nothing more.
    pub(crate) fn open(src: Box<dyn ReadAt>, max_size: u64) -> Result<Self, Error> {
        let size = src.len();
        if size > max_size {
            return Err(Error::TooLarge);
        }
        let marker_len = MARKER.len() as u64;
        if size < marker_len {
            return Err(Error::NoMarker);
        }
        let window = size.min(META_WINDOW);
        let tail_start = size - window;
        let mut tail = vec![0u8; usize::try_from(window).map_err(|_| Error::TooBig)?];
        read_exact_at(&*src, &mut tail, tail_start)?;
        let at = tail
            .windows(MARKER.len())
            .rposition(|w| w == MARKER)
            .ok_or(Error::NoMarker)?;
        drop(tail);
        let marker_at = tail_start + at as u64;
        let meta_start = marker_at + marker_len;
        let meta_len = size - meta_start;
        let mut pages = Pages::new();
        let val = {
            let mut d = Dec {
                src: &*src,
                pages: &mut pages,
                base: meta_start,
                len: meta_len,
                ops: 0,
                ptrs: 0,
            };
            let (v, _) = d.decode(0, 0, &Want::All).map_err(|_| Error::BadMetadata)?;
            v
        };
        let meta = Self::meta_of(&val)?;
        let node_bytes = u64::from(meta.record_size) / 4;
        let tree_size = u64::from(meta.node_count) * node_bytes;
        let data_start = tree_size + SEPARATOR;
        if data_start > marker_at {
            return Err(Error::TreeOutOfBounds);
        }
        let data_len = marker_at - data_start;
        if data_len == 0 {
            return Err(Error::EmptyData);
        }
        let mut db = Self {
            src,
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            size,
            meta,
            node_bytes,
            tree_size,
            data_start,
            data_len,
            v4: Next::Node(0),
        };
        if db.meta.ip_version == 6 {
            db.v4 = db.walk_zeros(&mut Pages::new())?;
        }
        Ok(db)
    }

    fn meta_of(v: &Val) -> Result<Meta, Error> {
        let uint = |k: &str| v.get(k).and_then(Val::uint).ok_or(Error::BadMetadata);
        let major = uint("binary_format_major_version")?;
        let ip = uint("ip_version")?;
        if major != 2 || !(ip == 4 || ip == 6) {
            return Err(Error::BadVersion);
        }
        let record_size = u16::try_from(uint("record_size")?).map_err(|_| Error::BadRecordSize)?;
        if !matches!(record_size, 24 | 28 | 32) {
            return Err(Error::BadRecordSize);
        }
        let node_count = u32::try_from(uint("node_count")?).map_err(|_| Error::BadMetadata)?;
        if node_count == 0 {
            return Err(Error::BadMetadata);
        }
        let database_type = v
            .get("database_type")
            .and_then(Val::str)
            .ok_or(Error::BadMetadata)?
            .to_owned();
        let build_epoch = uint("build_epoch")?;
        let description = v
            .get("description")
            .and_then(|d| d.get("en"))
            .and_then(Val::str)
            .unwrap_or_default()
            .to_owned();
        Ok(Meta {
            node_count,
            record_size,
            ip_version: u16::try_from(ip).map_err(|_| Error::BadVersion)?,
            database_type,
            build_epoch,
            description,
        })
    }

    /// The file's length.
    pub(crate) fn size(&self) -> u64 {
        self.size
    }

    /// The two records of node `n` (which is below `node_count`).
    fn node(&self, pages: &mut Pages, n: u32) -> Result<(u32, u32), Error> {
        let off = u64::from(n) * self.node_bytes;
        if off + self.node_bytes > self.tree_size {
            return Err(Error::Corrupt);
        }
        pages.bind(self.id);
        let mut b = [0u8; 8];
        let len = usize::try_from(self.node_bytes).map_err(|_| Error::Corrupt)?;
        let slice = b.get_mut(..len).ok_or(Error::Corrupt)?;
        pages.fetch(&*self.src, off, slice)?;
        Ok(records(self.meta.record_size, b))
    }

    /// What a record value means.
    fn next(&self, v: u32) -> Result<Next, Error> {
        let nc = self.meta.node_count;
        if v < nc {
            return Ok(Next::Node(v));
        }
        if v == nc {
            return Ok(Next::NoData);
        }
        let off = u64::from(v - nc);
        if off < SEPARATOR || off - SEPARATOR >= self.data_len {
            return Err(Error::BadPointer);
        }
        Ok(Next::Data(off - SEPARATOR))
    }

    /// Follows 96 zero bits from the root (an IPv4 address in an IPv6 tree is `::a.b.c.d`).
    fn walk_zeros(&self, pages: &mut Pages) -> Result<Next, Error> {
        let mut at = Next::Node(0);
        for _ in 0..96 {
            let Next::Node(n) = at else { break };
            let (left, _) = self.node(pages, n)?;
            at = self.next(left)?;
        }
        Ok(at)
    }

    /// The data section's offset for `ip`, or `None` when the tree has no data for it.
    pub(crate) fn find(&self, ip: IpAddr, pages: &mut Pages) -> Result<Option<u64>, Error> {
        let (bits, nbits, start) = match ip {
            IpAddr::V4(a) => self.v4_key(a),
            IpAddr::V6(a) => {
                if let Some(v4) = a.to_ipv4_mapped() {
                    self.v4_key(v4)
                } else if self.meta.ip_version == 4 {
                    return Ok(None);
                } else {
                    (a.octets(), 128usize, Next::Node(0))
                }
            }
        };
        let mut at = start;
        for i in 0..nbits {
            let Next::Node(n) = at else { break };
            let bit = (bits[i / 8] >> (7 - (i % 8))) & 1;
            let (l, r) = self.node(pages, n)?;
            at = self.next(if bit == 0 { l } else { r })?;
        }
        match at {
            Next::Node(_) => Err(Error::Corrupt),
            Next::NoData => Ok(None),
            Next::Data(o) => Ok(Some(o)),
        }
    }

    fn v4_key(&self, a: Ipv4Addr) -> ([u8; 16], usize, Next) {
        let mut bits = [0u8; 16];
        bits[..4].copy_from_slice(&a.octets());
        let start = if self.meta.ip_version == 6 {
            self.v4
        } else {
            Next::Node(0)
        };
        (bits, 32, start)
    }

    /// The record of `ip`, decoded for the keys the node uses.
    pub(crate) fn lookup(&self, ip: IpAddr, pages: &mut Pages) -> Result<Option<Location>, Error> {
        let Some(off) = self.find(ip, pages)? else {
            return Ok(None);
        };
        pages.bind(self.id);
        let mut d = Dec {
            src: &*self.src,
            pages,
            base: self.data_start,
            len: self.data_len,
            ops: 0,
            ptrs: 0,
        };
        let (v, _) = d.decode(off, 0, &LOCATION)?;
        Ok(Some(Location::from_val(&v)))
    }

    /// What the install pass adds to the tree pass (T26.10): the data section's first record and
    /// the records of a fixed set of addresses are decoded (a valid tree over garbage data is
    /// refused), and `database_type` must contain `kind` (a city file under the ASN name is
    /// refused). The word is compared without case.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "tests and single-kind checks call this wrapper over verify_records_any"
        )
    )]
    pub(crate) fn verify_records(&self, kind: &str) -> Result<(), Error> {
        self.verify_records_any(&[kind])
    }

    /// REQ: OBS-902 (T26.11) - like [`Self::verify_records`], accepting any of `kinds` in
    /// `database_type` (case-insensitive) so `MaxMind`, DB-IP, and custom MMDB editions all pass
    /// while mismatched editions are still refused.
    pub(crate) fn verify_records_any(&self, kinds: &[&str]) -> Result<(), Error> {
        let ty = self.meta.database_type.to_ascii_lowercase();
        if !kinds.iter().any(|k| ty.contains(&k.to_ascii_lowercase())) {
            return Err(Error::BadMetadata);
        }
        let mut pages = Pages::new();
        pages.bind(self.id);
        let mut d = Dec {
            src: &*self.src,
            pages: &mut pages,
            base: self.data_start,
            len: self.data_len,
            ops: 0,
            ptrs: 0,
        };
        d.decode(0, 0, &LOCATION)?;
        for a in PROBES {
            let ip: IpAddr = a.parse().map_err(|_| Error::Corrupt)?;
            self.lookup(ip, &mut pages)?;
        }
        Ok(())
    }

    /// The whole tree, in order, in 64 KiB pieces: every record is a node, "no data", or points
    /// inside the data section. One sequential read; run at install, before the file replaces
    /// the database in use. `tick` is called after each piece with the bytes checked and may stop
    /// the pass by returning false.
    pub(crate) fn verify_tree(&self, mut tick: impl FnMut(u64) -> bool) -> Result<(), Error> {
        let nb = usize::try_from(self.node_bytes).map_err(|_| Error::Corrupt)?;
        let per = (TREE_PIECE / nb).max(1);
        let mut buf = vec![0u8; per * nb];
        let mut node = 0u64;
        let total = u64::from(self.meta.node_count);
        while node < total {
            let n = usize::try_from((total - node).min(per as u64)).map_err(|_| Error::Corrupt)?;
            let part = buf.get_mut(..n * nb).ok_or(Error::Corrupt)?;
            read_exact_at(&*self.src, part, node * self.node_bytes)?;
            for chunk in part.chunks_exact(nb) {
                let mut b = [0u8; 8];
                b[..nb].copy_from_slice(chunk);
                let (l, r) = records(self.meta.record_size, b);
                self.next(l)?;
                self.next(r)?;
            }
            node += n as u64;
            if !tick(node * self.node_bytes) {
                return Err(Error::Budget);
            }
        }
        Ok(())
    }
}

/// The left and right records of one node's bytes.
fn records(record_size: u16, b: [u8; 8]) -> (u32, u32) {
    let be24 = |i: usize| u32::from_be_bytes([0, b[i], b[i + 1], b[i + 2]]);
    match record_size {
        24 => (be24(0), be24(3)),
        28 => (
            (u32::from(b[3] & 0xF0) << 20) | be24(0),
            (u32::from(b[3] & 0x0F) << 24) | be24(4),
        ),
        _ => (
            u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        ),
    }
}

#[cfg(test)]
pub(crate) mod build;
#[cfg(test)]
mod tests;
