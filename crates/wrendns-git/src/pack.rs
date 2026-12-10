//! Packfiles: version 2, objects zlib-compressed, deltas against an earlier offset in the
//! pack (`ofs-delta`) or an object ID in it (`ref-delta`; thin packs are never requested).

use std::collections::HashMap;

use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZFlush, MZStatus};

/// An object's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Commit,
    Tree,
    Blob,
    Tag,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Tree => "tree",
            Self::Blob => "blob",
            Self::Tag => "tag",
        }
    }
}

/// A full (undeltified) object.
#[derive(Debug, Clone)]
pub struct Object {
    pub kind: Kind,
    pub data: Vec<u8>,
}

/// The object ID (SHA-1 hex) of `kind` + `data`.
pub fn oid(kind: Kind, data: &[u8]) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(format!("{} {}\0", kind.name(), data.len()).as_bytes());
    ctx.update(data);
    hex(ctx.finish().as_ref())
}

pub(crate) fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

/// Inflates one zlib stream at the start of `input`, at most `limit` bytes of output.
/// Returns the data and how many input bytes the stream took.
fn inflate_one(input: &[u8], size: usize, limit: usize) -> Result<(Vec<u8>, usize), String> {
    if size > limit {
        return Err(format!(
            "object of {size} bytes exceeds the {limit}-byte limit"
        ));
    }
    let mut state = InflateState::new_boxed(DataFormat::Zlib);
    let mut out = vec![0u8; size];
    let (mut read, mut written) = (0, 0);
    loop {
        let r = inflate(
            &mut state,
            &input[read..],
            &mut out[written..],
            MZFlush::Finish,
        );
        read += r.bytes_consumed;
        written += r.bytes_written;
        match r.status {
            Ok(MZStatus::StreamEnd) => break,
            Ok(_) if r.bytes_consumed == 0 && r.bytes_written == 0 => {
                return Err("truncated object in pack".into());
            }
            Ok(_) => {}
            Err(e) => return Err(format!("corrupt object in pack: {e:?}")),
        }
    }
    if written != size {
        return Err("object size mismatch in pack".into());
    }
    Ok((out, read))
}

/// What a pack may cost to read (REQ: CLU-003; ADR-253): one object, all of them together, and
/// how many there are. A pack that goes past any of them is refused as a whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// The most one object (or one delta's result) may inflate to.
    pub object: usize,
    /// The most the whole pack may inflate to: every object, delta and delta result counted.
    pub total: usize,
    /// The most objects the pack may hold.
    pub objects: usize,
}

impl Budget {
    /// The most objects a pack may hold: the history check reads up to 1,000 commits, and a
    /// server without partial clone sends the trees and files of a shallow fetch as well.
    pub const MAX_OBJECTS: usize = 16_384;
    /// The whole pack may inflate to this many times the per-object limit: the same factor the
    /// transport allows the response to be larger than the file it is for.
    pub const TOTAL_FACTOR: usize = 16;

    /// The budget for a per-object limit of `limit` bytes.
    pub fn for_object_limit(limit: usize) -> Self {
        Self {
            object: limit,
            total: limit.saturating_mul(Self::TOTAL_FACTOR),
            objects: Self::MAX_OBJECTS,
        }
    }
}

/// Reads a base-128 length at `*p` (least significant group first). A length that does not fit
/// in a `usize` is an error, not a wrapped value.
fn length(d: &[u8], p: &mut usize) -> Result<usize, String> {
    let (mut v, mut shift) = (0usize, 0u32);
    loop {
        let b = *d.get(*p).ok_or("truncated delta")?;
        *p = p.checked_add(1).ok_or("truncated delta")?;
        let part = usize::from(b & 0x7f);
        let shifted = part
            .checked_shl(shift)
            .filter(|s| s >> shift == part)
            .ok_or("length too large")?;
        v |= shifted;
        if b & 0x80 == 0 {
            return Ok(v);
        }
        shift = shift.checked_add(7).ok_or("length too large")?;
    }
}

/// Applies a delta to `base`. The result is at most `limit` bytes (and `left`, what is left of
/// the pack's budget), and it never grows past the size the delta declares: every instruction
/// is checked before it appends.
fn apply_delta(base: &[u8], delta: &[u8], limit: usize, left: usize) -> Result<Vec<u8>, String> {
    let mut p = 0;
    let src = length(delta, &mut p)?;
    let dst = length(delta, &mut p)?;
    if src != base.len() {
        return Err("delta base size mismatch".into());
    }
    if dst > limit {
        return Err(format!(
            "object of {dst} bytes exceeds the {limit}-byte limit"
        ));
    }
    if dst > left {
        return Err(format!(
            "the pack inflates to more than its byte budget (a delta would add {dst} bytes with {left} left)"
        ));
    }
    let mut out = Vec::with_capacity(dst);
    while p < delta.len() {
        let op = delta[p];
        p += 1;
        if op & 0x80 != 0 {
            let mut field = |bits: u8, shift_bits: [u32; 4], n: usize| -> Result<usize, String> {
                let mut v = 0usize;
                for (i, s) in shift_bits.iter().take(n).enumerate() {
                    if bits & (1 << i) != 0 {
                        v |= usize::from(*delta.get(p).ok_or("truncated delta")?) << s;
                        p += 1;
                    }
                }
                Ok(v)
            };
            let offset = field(op, [0, 8, 16, 24], 4)?;
            let mut size = field(op >> 4, [0, 8, 16, 0], 3)?;
            if size == 0 {
                size = 0x10000;
            }
            if out.len().checked_add(size).is_none_or(|n| n > dst) {
                return Err("delta result larger than its declared size".into());
            }
            let end = offset
                .checked_add(size)
                .ok_or("delta copies outside its base")?;
            let chunk = base
                .get(offset..end)
                .ok_or("delta copies outside its base")?;
            out.extend_from_slice(chunk);
        } else if op != 0 {
            let n = usize::from(op);
            if out.len().checked_add(n).is_none_or(|len| len > dst) {
                return Err("delta result larger than its declared size".into());
            }
            let end = p.checked_add(n).ok_or("truncated delta")?;
            out.extend_from_slice(delta.get(p..end).ok_or("truncated delta")?);
            p = end;
        } else {
            return Err("reserved delta opcode".into());
        }
    }
    if out.len() != dst {
        return Err("delta result size mismatch".into());
    }
    Ok(out)
}

/// Reads an object's header at `*p`: its type, and its size as a varint (4 bits in the first
/// byte, then 7 a byte). A size that does not fit is an error, not a wrapped value.
fn object_header(pack: &[u8], p: &mut usize) -> Result<(u8, usize), String> {
    let mut b = *pack.get(*p).ok_or("truncated pack")?;
    *p += 1;
    let ty = (b >> 4) & 7;
    let mut size = usize::from(b & 0x0f);
    let mut shift = 4u32;
    while b & 0x80 != 0 {
        b = *pack.get(*p).ok_or("truncated pack")?;
        *p += 1;
        let part = usize::from(b & 0x7f);
        size |= part
            .checked_shl(shift)
            .filter(|s| s >> shift == part)
            .ok_or("object size too large")?;
        shift += 7;
        if shift > 60 {
            return Err("object size too large".into());
        }
    }
    Ok((ty, size))
}

/// Reads an `ofs-delta` offset at `*p`: a big-endian base-128 varint, each continuation adding
/// one. An offset that does not fit is an error.
fn ofs_offset(pack: &[u8], p: &mut usize) -> Result<usize, String> {
    let mut c = *pack.get(*p).ok_or("truncated pack")?;
    *p += 1;
    let mut off = usize::from(c & 0x7f);
    while c & 0x80 != 0 {
        c = *pack.get(*p).ok_or("truncated pack")?;
        *p += 1;
        off = off
            .checked_add(1)
            .and_then(|v| v.checked_mul(128))
            .ok_or("bad delta offset")?
            | usize::from(c & 0x7f);
    }
    Ok(off)
}

/// Reads every object in a pack, resolving deltas. Each object is at most `limit` bytes, and the
/// pack as a whole within [`Budget::for_object_limit`].
pub fn read(pack: &[u8], limit: usize) -> Result<HashMap<String, Object>, String> {
    read_within(pack, Budget::for_object_limit(limit))
}

/// Reads every object in a pack, resolving deltas, within `budget`. The budget is checked
/// before each object is inflated and before each delta is applied, so a pack that goes past it
/// is refused without the memory having been used.
pub fn read_within(pack: &[u8], budget: Budget) -> Result<HashMap<String, Object>, String> {
    if pack.get(..4) != Some(b"PACK") {
        return Err("not a packfile".into());
    }
    let be32 = |i: usize| -> Result<u32, String> {
        let b: [u8; 4] = pack
            .get(i..i + 4)
            .ok_or("truncated pack")?
            .try_into()
            .map_err(|_| "pack")?;
        Ok(u32::from_be_bytes(b))
    };
    if be32(4)? != 2 {
        return Err("unsupported pack version".into());
    }
    let count = be32(8)? as usize;
    if count > budget.objects {
        return Err(format!(
            "the pack holds {count} objects, over the {}-object budget",
            budget.objects
        ));
    }
    let over_total = || {
        format!(
            "the pack inflates to more than the {}-byte budget",
            budget.total
        )
    };
    let mut p = 12;
    let mut spent = 0usize;
    // The ID of the object at each offset (for ofs-delta); the objects by ID (for ref-delta and
    // the result). Each object is held once.
    let mut at: HashMap<usize, String> = HashMap::new();
    let mut by_id: HashMap<String, Object> = HashMap::new();
    for _ in 0..count {
        let start = p;
        let (ty, size) = object_header(pack, &mut p)?;
        // What this object may still use of the budget, and of its own limit.
        let left = budget.total.saturating_sub(spent);
        if size > left {
            return Err(over_total());
        }
        let (kind, data) = match ty {
            1..=4 => {
                let (data, used) = inflate_one(&pack[p..], size, budget.object)?;
                p += used;
                let kind = match ty {
                    1 => Kind::Commit,
                    2 => Kind::Tree,
                    3 => Kind::Blob,
                    _ => Kind::Tag,
                };
                (kind, data)
            }
            6 => {
                // ofs-delta: base at (start - offset), offset in a big-endian base-128 varint.
                let off = ofs_offset(pack, &mut p)?;
                let base_at = start.checked_sub(off).ok_or("bad delta offset")?;
                let base = at
                    .get(&base_at)
                    .and_then(|id| by_id.get(id))
                    .ok_or("delta base missing")?;
                let (delta, used) = inflate_one(&pack[p..], size, budget.object)?;
                p += used;
                spent = spent.checked_add(size).ok_or_else(over_total)?;
                let left = budget.total.saturating_sub(spent);
                (
                    base.kind,
                    apply_delta(&base.data, &delta, budget.object, left)?,
                )
            }
            7 => {
                let end = p.checked_add(20).ok_or("truncated pack")?;
                let base_id = hex(pack.get(p..end).ok_or("truncated pack")?);
                p = end;
                let base = by_id
                    .get(&base_id)
                    .ok_or("ref-delta base not in the pack")?;
                let (delta, used) = inflate_one(&pack[p..], size, budget.object)?;
                p += used;
                spent = spent.checked_add(size).ok_or_else(over_total)?;
                let left = budget.total.saturating_sub(spent);
                (
                    base.kind,
                    apply_delta(&base.data, &delta, budget.object, left)?,
                )
            }
            t => return Err(format!("unknown object type {t}")),
        };
        // A plain object is charged here; a delta was charged for its own bytes above, and its
        // result is charged now.
        spent = spent.checked_add(data.len()).ok_or_else(over_total)?;
        if spent > budget.total {
            return Err(over_total());
        }
        let id = oid(kind, &data);
        at.insert(start, id.clone());
        by_id.entry(id).or_insert(Object { kind, data });
    }
    Ok(by_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_copy_and_insert() {
        let base = b"hello world";
        // src 11, dst 9: copy 5 from 0 ("hello"), insert " me!"
        let delta = [11u8, 9, 0x80 | 0x10, 5, 4, b' ', b'm', b'e', b'!'];
        assert_eq!(
            apply_delta(base, &delta, 100, usize::MAX).unwrap(),
            b"hello me!"
        );
        assert!(
            apply_delta(base, &delta, 3, usize::MAX).is_err(),
            "over the limit"
        );
    }

    /// One pack entry: the type and size header, then the zlib stream of `data`.
    fn entry(ty: u8, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut size = data.len();
        let mut first = (ty << 4) | u8::try_from(size & 0x0f).unwrap();
        size >>= 4;
        while size > 0 {
            out.push(first | 0x80);
            first = u8::try_from(size & 0x7f).unwrap();
            size >>= 7;
        }
        out.push(first);
        out.extend(miniz_oxide::deflate::compress_to_vec_zlib(data, 6));
        out
    }

    /// A version-2 pack of `entries` (the trailer is not read).
    fn pack_of(count: u32, entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = b"PACK".to_vec();
        out.extend(2u32.to_be_bytes());
        out.extend(count.to_be_bytes());
        for e in entries {
            out.extend(e);
        }
        out.extend([0u8; 20]);
        out
    }

    /// A delta header (the base and result sizes) and then `ops`.
    fn delta_of(src: usize, dst: usize, ops: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for mut n in [src, dst] {
            loop {
                let low = u8::try_from(n & 0x7f).unwrap();
                n >>= 7;
                if n == 0 {
                    out.push(low);
                    break;
                }
                out.push(low | 0x80);
            }
        }
        out.extend(ops);
        out
    }

    /// REQ: CLU-003 (ADR-253) — a delta's output is checked against the size it declares before
    /// each instruction appends, so a run of 64 KiB copies stops at the declared size and not
    /// after the whole delta has been applied.
    #[test]
    fn clu_003_a_delta_cannot_grow_past_the_limit_before_it_is_checked() {
        let base = vec![0u8; 0x10000];
        // Declares one 64 KiB copy, then asks for 200 more (0x80: offset 0, size 0 = 64 KiB).
        let delta = delta_of(base.len(), 0x10000, &[0x80u8; 201]);
        let started = std::time::Instant::now();
        let err = apply_delta(&base, &delta, 1 << 20, usize::MAX).unwrap_err();
        assert!(err.contains("declared size"), "{err}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        // An insert is checked the same way.
        let mut ops = vec![0x80u8];
        ops.extend([5, b'a', b'b', b'c', b'd', b'e']);
        let delta = delta_of(base.len(), 0x10000, &ops);
        let err = apply_delta(&base, &delta, 1 << 20, usize::MAX).unwrap_err();
        assert!(err.contains("declared size"), "{err}");
        // A copy that is exactly the declared size is fine.
        let delta = delta_of(base.len(), 0x10000, &[0x80]);
        assert_eq!(
            apply_delta(&base, &delta, 1 << 20, usize::MAX)
                .unwrap()
                .len(),
            0x10000
        );
    }

    /// REQ: CLU-003 (ADR-253) — a copy range outside the base is refused, including one whose end
    /// does not fit in a `usize`.
    #[test]
    fn clu_003_a_copy_outside_its_base_is_refused() {
        let base = vec![7u8; 100];
        // offset 0xFFFFFFFF, size 0x10000 (no size bytes).
        let delta = delta_of(100, 0x10000, &[0x8f, 0xff, 0xff, 0xff, 0xff]);
        assert!(
            apply_delta(&base, &delta, 1 << 20, usize::MAX)
                .unwrap_err()
                .contains("outside its base")
        );
        // offset 50, size 100: past the end.
        let delta = delta_of(100, 100, &[0x80 | 0x01 | 0x10, 50, 100]);
        assert!(
            apply_delta(&base, &delta, 1 << 20, usize::MAX)
                .unwrap_err()
                .contains("outside its base")
        );
    }

    /// REQ: CLU-003 (ADR-253) — a length that does not fit is an error, not a wrapped value.
    #[test]
    fn clu_003_a_length_that_does_not_fit_is_an_error() {
        let base = b"hello";
        // A base size written in 11 groups of 7 bits.
        let mut delta = vec![0xffu8; 10];
        delta.push(0x01);
        delta.extend([5, 0x80]);
        let err = apply_delta(base, &delta, 100, usize::MAX).unwrap_err();
        assert!(err.contains("too large"), "{err}");
        // An offset in an ofs-delta header that does not fit.
        let blob = entry(3, b"base");
        let mut bad = vec![(6 << 4) | 1];
        bad.extend([0xffu8; 20]);
        bad.push(0x00);
        bad.extend(miniz_oxide::deflate::compress_to_vec_zlib(b"x", 6));
        let pack = pack_of(2, &[blob, bad]);
        let err = read(&pack, 1 << 20).unwrap_err();
        assert!(err.contains("bad delta offset"), "{err}");
    }

    /// REQ: CLU-003 (ADR-253) — the size in an object's own header is exact too: eleven groups of
    /// seven bits do not fit a `usize` and are an error, with no allocation made for them.
    #[test]
    fn clu_003_an_object_size_that_does_not_fit_is_an_error() {
        // A blob header whose size continues for ten more bytes, then ends.
        let mut bad = vec![0xBFu8];
        bad.extend([0xffu8; 10]);
        bad.push(0x01);
        let pack = pack_of(1, &[bad]);
        let err = read(&pack, 1 << 20).unwrap_err();
        assert!(err.contains("too large"), "{err}");
        // The same header with a size that fits is read as far as its (missing) data.
        let mut ok = vec![0xB5u8, 0x01];
        ok.extend(miniz_oxide::deflate::compress_to_vec_zlib(&[7u8; 21], 6));
        assert_eq!(read(&pack_of(1, &[ok]), 1 << 20).unwrap().len(), 1);
    }

    /// REQ: CLU-003 (ADR-253) — all the objects of a pack together are read within one budget
    /// (16 times the per-object limit), however small each one is.
    #[test]
    fn clu_003_a_pack_is_read_within_a_budget_for_all_its_objects() {
        // 20 objects of 60 KiB (each a different byte, so each is its own object): 1.2 MiB
        // against a budget of 16 x 64 KiB = 1 MiB.
        let entries: Vec<Vec<u8>> = (0..20u8).map(|i| entry(3, &vec![i; 60 * 1024])).collect();
        let pack = pack_of(20, &entries);
        let err = read(&pack, 64 * 1024).unwrap_err();
        assert!(err.contains("budget"), "{err}");
        // Seventeen of them (1020 KiB) fit.
        let pack = pack_of(17, &entries[..17]);
        assert_eq!(read(&pack, 64 * 1024).unwrap().len(), 17);
    }

    /// REQ: CLU-003 (ADR-253) — a pack that says it holds more objects than the budget allows is
    /// refused from its header.
    #[test]
    fn clu_003_a_pack_with_too_many_objects_is_refused() {
        let max = u32::try_from(Budget::MAX_OBJECTS).unwrap();
        let err = read(&pack_of(max + 1, &[]), 1 << 20).unwrap_err();
        assert!(err.contains("object budget"), "{err}");
        // At the limit the count is accepted (the empty pack is then found to be short).
        let err = read(&pack_of(max, &[]), 1 << 20).unwrap_err();
        assert!(!err.contains("object budget"), "{err}");
    }

    /// REQ: CLU-003 (ADR-253) — a delta object's result counts against the budget too: a small
    /// delta that copies a large base many times cannot get past it.
    #[test]
    fn clu_003_a_delta_result_counts_against_the_pack_budget() {
        let base = vec![0u8; 0x10000];
        // A chain of ofs-deltas, each rebuilding the 64 KiB object before it from a 7-byte delta.
        let chain = |deltas: u32| {
            let mut entries = vec![entry(3, &base)];
            for _ in 0..deltas {
                let delta = delta_of(base.len(), 0x10000, &[0x80]);
                let mut e = vec![(6 << 4) | u8::try_from(delta.len()).unwrap()];
                let back = entries.last().map_or(0, Vec::len);
                assert!(back < 128);
                e.push(u8::try_from(back).unwrap());
                e.extend(miniz_oxide::deflate::compress_to_vec_zlib(&delta, 6));
                entries.push(e);
            }
            pack_of(deltas + 1, &entries)
        };
        // Per-object limit 64 KiB, so the whole pack may inflate to 16 x 64 KiB = 1 MiB.
        assert_eq!(read(&chain(10), 0x10000).unwrap().len(), 1, "same content");
        let err = read(&chain(20), 0x10000).unwrap_err();
        assert!(err.contains("budget"), "{err}");
    }

    #[test]
    fn object_ids_match_git() {
        // `echo -n hello | git hash-object --stdin`
        assert_eq!(
            oid(Kind::Blob, b"hello"),
            "b6fc4c620b67d95f953a5c1c1230aaab5db5a1b0"
        );
    }
}
