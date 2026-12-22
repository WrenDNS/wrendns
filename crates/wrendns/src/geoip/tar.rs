// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-902, NFR-001 (T26.11, ADR-1122 section 2) — minimal streaming `ustar` reader for
//! `.tar.gz` GeoIP archives (`MaxMind` `GeoLite`/`GeoIP2` and custom mirrors).
//!
//! Reads 512-byte tar headers straight out of [`super::disk::inflate_gzip`], streams the single
//! regular `.mmdb` file to disk at the configured write rate with page-cache eviction, and refuses
//! symlinks, hardlinks, device nodes, FIFOs, unknown entry types, non-empty `linkname`, absolute
//! paths, backslashes, Windows drive prefixes, and `..` path segments. Zero new crates, bounded
//! memory (~128 KiB regardless of archive size).

use std::fs::File;
use std::io::{Read, Write};

use super::disk::{self, SYNC_EVERY, Throttle};
use super::ttgeo::Reject;

const BLOCK: usize = 512;
const WRITE_PIECE: usize = 64 * 1024;
const MAX_PAX: usize = 64 * 1024;
const MAX_LONGNAME: usize = 4 * 1024;
/// Extra headroom for tar headers, LICENSE/README files, and trailing zero blocks.
const TAR_OVERHEAD: u64 = 4 * 1024 * 1024;

/// Whether `block` starts with a valid non-zero tar header (used to distinguish `.tar.gz` from
/// plain `.mmdb.gz`).
pub(crate) fn looks_like_tar_header(block: &[u8]) -> bool {
    if block.len() < BLOCK {
        return false;
    }
    let header = &block[..BLOCK];
    !is_all_zero(header) && checksum_ok(header)
}

/// Streams a `.tar.gz` from `r`, extracting the single regular `.mmdb` file into `out` paced at
/// `rate` bytes/s and refusing archives larger than `max_out` or containing unsafe entries/paths.
pub(crate) fn extract_mmdb_from_targz<R: Read>(
    r: R,
    out: &mut File,
    max_out: u64,
    rate: u64,
) -> Result<u64, String> {
    let mut ex = TarExtractor::new(out, max_out, rate);
    let mut tar_err: Option<String> = None;
    let res = disk::inflate_gzip(r, max_out.saturating_add(TAR_OVERHEAD), |chunk| {
        if let Err(code) = ex.feed(chunk) {
            tar_err = Some(code);
            return Err(Reject::Corrupt);
        }
        Ok(())
    });
    if let Some(code) = tar_err {
        return Err(code);
    }
    if let Err(reject) = res {
        return Err(reject.code().to_owned());
    }
    ex.finish()
}

enum EntryMode {
    Header,
    /// Skipping a non-MMDB regular file (e.g., `LICENSE.txt`, `README.txt`).
    Skip,
    /// Writing the single `.mmdb` file directly to `out`.
    Extract,
    /// Buffering a PAX extended header (`x`) to inspect `path=` / `linkpath=`.
    Pax,
    /// Buffering a global PAX header (`g`): validated, never applied as next entry's `path=`.
    PaxGlobal,
    /// Buffering a GNU long filename (`L`).
    GnuLongName,
}

struct TarExtractor<'a> {
    out: &'a mut File,
    max_out: u64,
    throttle: Throttle,
    pending_out: Vec<u8>,
    written: u64,
    since_sync: u64,
    dropped: u64,
    hdr_buf: [u8; BLOCK],
    hdr_len: usize,
    mode: EntryMode,
    remaining: u64,
    pad: usize,
    meta_buf: Vec<u8>,
    pax_path: Option<String>,
    gnu_longname: Option<String>,
    found_mmdb: bool,
    mmdb_bytes: u64,
    saw_zero_block: bool,
    done: bool,
}

impl<'a> TarExtractor<'a> {
    fn new(out: &'a mut File, max_out: u64, rate: u64) -> Self {
        Self {
            out,
            max_out,
            throttle: Throttle::new(rate),
            pending_out: Vec::with_capacity(WRITE_PIECE),
            written: 0,
            since_sync: 0,
            dropped: 0,
            hdr_buf: [0u8; BLOCK],
            hdr_len: 0,
            mode: EntryMode::Header,
            remaining: 0,
            pad: 0,
            meta_buf: Vec::new(),
            pax_path: None,
            gnu_longname: None,
            found_mmdb: false,
            mmdb_bytes: 0,
            saw_zero_block: false,
            done: false,
        }
    }

    fn feed(&mut self, mut data: &[u8]) -> Result<(), String> {
        while !data.is_empty() {
            if self.done {
                // Allow only zero padding after end-of-archive markers.
                if !is_all_zero(data) {
                    return Err("corrupt_download".to_owned());
                }
                return Ok(());
            }
            match self.mode {
                EntryMode::Header => {
                    let take = (BLOCK - self.hdr_len).min(data.len());
                    self.hdr_buf[self.hdr_len..self.hdr_len + take].copy_from_slice(&data[..take]);
                    self.hdr_len += take;
                    data = &data[take..];
                    if self.hdr_len == BLOCK {
                        self.hdr_len = 0;
                        self.handle_header()?;
                    }
                }
                EntryMode::Skip
                | EntryMode::Extract
                | EntryMode::Pax
                | EntryMode::PaxGlobal
                | EntryMode::GnuLongName => {
                    if self.remaining > 0 {
                        let take = usize::try_from(self.remaining.min(data.len() as u64))
                            .unwrap_or(data.len());
                        let slice = &data[..take];
                        match self.mode {
                            EntryMode::Extract => self.write_mmdb(slice)?,
                            EntryMode::Pax | EntryMode::PaxGlobal | EntryMode::GnuLongName => {
                                self.meta_buf.extend_from_slice(slice);
                            }
                            EntryMode::Skip | EntryMode::Header => {}
                        }
                        self.remaining -= take as u64;
                        data = &data[take..];
                        if self.remaining == 0 {
                            self.finish_entry_data()?;
                        }
                    } else if self.pad > 0 {
                        let take = self.pad.min(data.len());
                        self.pad -= take;
                        data = &data[take..];
                        if self.pad == 0 {
                            self.mode = EntryMode::Header;
                        }
                    } else {
                        self.mode = EntryMode::Header;
                    }
                }
            }
        }
        Ok(())
    }

    fn handle_header(&mut self) -> Result<(), String> {
        let h = self.hdr_buf;
        if is_all_zero(&h) {
            if self.saw_zero_block {
                self.done = true;
            } else {
                self.saw_zero_block = true;
            }
            return Ok(());
        }
        self.saw_zero_block = false;
        if !checksum_ok(&h) {
            return Err("corrupt_download".to_owned());
        }
        let typeflag = h[156];
        // Any non-empty linkname is refused outright (symlinks/hardlinks or disguised headers).
        if !nul_trimmed(&h[157..257]).is_empty() {
            return Err("tar_unsafe_entry".to_owned());
        }
        let size = parse_size(&h[124..136])?;
        let pad = padding_for(size);

        match typeflag {
            b'x' | b'g' => {
                if size > MAX_PAX as u64 {
                    return Err("tar_unsafe_entry".to_owned());
                }
                self.meta_buf.clear();
                self.remaining = size;
                self.pad = pad;
                self.mode = if typeflag == b'g' {
                    EntryMode::PaxGlobal
                } else {
                    EntryMode::Pax
                };
                if size == 0 {
                    self.finish_entry_data()?;
                }
                Ok(())
            }
            b'L' => {
                if size > MAX_LONGNAME as u64 {
                    return Err("tar_unsafe_path".to_owned());
                }
                self.meta_buf.clear();
                self.remaining = size;
                self.pad = pad;
                self.mode = EntryMode::GnuLongName;
                if size == 0 {
                    self.finish_entry_data()?;
                }
                Ok(())
            }
            b'5' => {
                let path = self.resolve_path(&h)?;
                validate_path(&path)?;
                if size != 0 {
                    return Err("corrupt_download".to_owned());
                }
                Ok(())
            }
            b'0' | 0 => {
                let path = self.resolve_path(&h)?;
                validate_path(&path)?;
                if is_mmdb_path(&path) {
                    if self.found_mmdb {
                        return Err("tar_multiple_mmdb".to_owned());
                    }
                    if size > self.max_out {
                        return Err("too_large".to_owned());
                    }
                    self.found_mmdb = true;
                    self.mmdb_bytes = size;
                    self.mode = EntryMode::Extract;
                } else {
                    self.mode = EntryMode::Skip;
                }
                self.remaining = size;
                self.pad = pad;
                if size == 0 {
                    self.finish_entry_data()?;
                }
                Ok(())
            }
            // Refuses symlinks (2), hardlinks (1), char/block devices (3/4), FIFOs (6), and unknown types.
            _ => Err("tar_unsafe_entry".to_owned()),
        }
    }

    fn resolve_path(&mut self, h: &[u8; BLOCK]) -> Result<String, String> {
        let pax = self.pax_path.take();
        let gnu = self.gnu_longname.take();
        if let Some(p) = pax {
            return Ok(p);
        }
        if let Some(p) = gnu {
            return Ok(p);
        }
        let name = std::str::from_utf8(nul_trimmed(&h[0..100]))
            .map_err(|_| "tar_unsafe_path".to_owned())?;
        let prefix = if &h[257..262] == b"ustar" {
            std::str::from_utf8(nul_trimmed(&h[345..500]))
                .map_err(|_| "tar_unsafe_path".to_owned())?
        } else {
            ""
        };
        if prefix.is_empty() {
            Ok(name.to_owned())
        } else {
            Ok(format!("{prefix}/{name}"))
        }
    }

    fn finish_entry_data(&mut self) -> Result<(), String> {
        match self.mode {
            EntryMode::Pax => {
                let text = std::str::from_utf8(&self.meta_buf)
                    .map_err(|_| "tar_unsafe_path".to_owned())?;
                if let Some(path) = parse_pax_path(text)? {
                    validate_path(&path)?;
                    self.pax_path = Some(path);
                }
                self.meta_buf.clear();
            }
            EntryMode::PaxGlobal => {
                let text = std::str::from_utf8(&self.meta_buf)
                    .map_err(|_| "tar_unsafe_path".to_owned())?;
                if let Some(path) = parse_pax_path(text)? {
                    validate_path(&path)?;
                }
                self.meta_buf.clear();
            }
            EntryMode::GnuLongName => {
                let trimmed = nul_trimmed(&self.meta_buf);
                let path =
                    std::str::from_utf8(trimmed).map_err(|_| "tar_unsafe_path".to_owned())?;
                validate_path(path)?;
                self.gnu_longname = Some(path.to_owned());
                self.meta_buf.clear();
            }
            EntryMode::Extract | EntryMode::Skip | EntryMode::Header => {}
        }
        if self.pad == 0 {
            self.mode = EntryMode::Header;
        }
        Ok(())
    }

    fn write_mmdb(&mut self, mut data: &[u8]) -> Result<(), String> {
        while !data.is_empty() {
            let room = WRITE_PIECE - self.pending_out.len();
            let take = room.min(data.len());
            self.pending_out.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.pending_out.len() >= WRITE_PIECE {
                self.flush_out()?;
                if self.since_sync >= SYNC_EVERY {
                    self.out
                        .sync_data()
                        .map_err(|_| "write_failed".to_owned())?;
                    disk::drop_cache(self.out, self.dropped, self.written - self.dropped);
                    self.dropped = self.written;
                    self.since_sync = 0;
                }
            }
        }
        Ok(())
    }

    fn flush_out(&mut self) -> Result<(), String> {
        if self.pending_out.is_empty() {
            return Ok(());
        }
        self.out
            .write_all(&self.pending_out)
            .map_err(|_| "write_failed".to_owned())?;
        let n = self.pending_out.len() as u64;
        self.written += n;
        self.since_sync += n;
        self.throttle.pace(n);
        self.pending_out.clear();
        Ok(())
    }

    fn finish(mut self) -> Result<u64, String> {
        if !matches!(self.mode, EntryMode::Header) || self.hdr_len != 0 {
            return Err("corrupt_download".to_owned());
        }
        if !self.found_mmdb {
            return Err("tar_no_mmdb".to_owned());
        }
        self.flush_out()?;
        self.out.sync_all().map_err(|_| "write_failed".to_owned())?;
        disk::drop_cache(self.out, self.dropped, self.written - self.dropped);
        Ok(self.mmdb_bytes)
    }
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

fn nul_trimmed(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    &bytes[..end]
}

fn checksum_ok(header: &[u8]) -> bool {
    let raw = nul_trimmed(&header[148..156]);
    let s = match std::str::from_utf8(raw) {
        Ok(s) => s.trim(),
        Err(_) => return false,
    };
    let Ok(want) = u32::from_str_radix(s, 8) else {
        return false;
    };
    let mut sum = 0u32;
    for (i, &b) in header.iter().enumerate() {
        sum += if (148..156).contains(&i) {
            u32::from(b' ')
        } else {
            u32::from(b)
        };
    }
    sum == want
}

fn parse_size(field: &[u8]) -> Result<u64, String> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        // GNU base-256 size encoding: refuse negative or overflow.
        if field[0] & 0x40 != 0 {
            return Err("corrupt_download".to_owned());
        }
        let mut n = u64::from(field[0] & 0x3f);
        for &b in &field[1..] {
            n = n
                .checked_mul(256)
                .and_then(|v| v.checked_add(u64::from(b)))
                .ok_or_else(|| "too_large".to_owned())?;
        }
        return Ok(n);
    }
    let s = std::str::from_utf8(nul_trimmed(field))
        .map_err(|_| "corrupt_download".to_owned())?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| "corrupt_download".to_owned())
}

fn padding_for(size: u64) -> usize {
    let rem = size % (BLOCK as u64);
    if rem == 0 {
        0
    } else {
        usize::try_from((BLOCK as u64) - rem).unwrap_or(0)
    }
}

fn is_mmdb_path(path: &str) -> bool {
    path.len() >= 5 && path[path.len() - 5..].eq_ignore_ascii_case(".mmdb")
}

/// Refuses absolute paths, Windows drive letters, backslashes, NUL bytes, and any `..` segment.
pub(crate) fn validate_path(path: &str) -> Result<(), String> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || (path.len() >= 2 && path.as_bytes()[1] == b':')
    {
        return Err("tar_unsafe_path".to_owned());
    }
    for seg in path.split('/') {
        if seg == ".." {
            return Err("tar_unsafe_path".to_owned());
        }
    }
    Ok(())
}

/// Parses PAX extended header lines (`<len> <key>=<value>\n`) and returns the `path` value if set.
fn parse_pax_path(text: &str) -> Result<Option<String>, String> {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    let mut found = None;
    while pos < bytes.len() {
        let Some(sp) = bytes[pos..].iter().position(|&b| b == b' ') else {
            return Err("tar_unsafe_path".to_owned());
        };
        let len_str =
            std::str::from_utf8(&bytes[pos..pos + sp]).map_err(|_| "tar_unsafe_path".to_owned())?;
        let rec_len: usize = len_str.parse().map_err(|_| "tar_unsafe_path".to_owned())?;
        if rec_len <= sp + 2 || pos + rec_len > bytes.len() {
            return Err("tar_unsafe_path".to_owned());
        }
        let rec = &text[pos + sp + 1..pos + rec_len];
        let rec = rec.strip_suffix('\n').unwrap_or(rec);
        if rec.starts_with("linkpath=") {
            return Err("tar_unsafe_entry".to_owned());
        }
        if let Some(val) = rec.strip_prefix("path=") {
            found = Some(val.to_owned());
        }
        pos += rec_len;
    }
    Ok(found)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Helper to build a valid `ustar` tar archive inside gzip (also reused by provider tests).
    pub(crate) fn make_tar_gz(entries: &[(&str, u8, &str, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for &(name, typeflag, linkname, body) in entries {
            let mut h = [0u8; BLOCK];
            let nb = name.as_bytes();
            let take = nb.len().min(100);
            h[..take].copy_from_slice(&nb[..take]);
            h[100..108].copy_from_slice(b"0000644\0");
            h[108..116].copy_from_slice(b"0000000\0");
            h[116..124].copy_from_slice(b"0000000\0");
            let sz = format!("{:011o}\0", body.len());
            h[124..136].copy_from_slice(sz.as_bytes());
            h[136..148].copy_from_slice(b"00000000000\0");
            h[148..156].copy_from_slice(b"        ");
            h[156] = typeflag;
            let lb = linkname.as_bytes();
            let ltake = lb.len().min(100);
            h[157..157 + ltake].copy_from_slice(&lb[..ltake]);
            h[257..263].copy_from_slice(b"ustar\0");
            h[263..265].copy_from_slice(b"00");
            let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
            let cs = format!("{sum:06o}\0 ");
            h[148..156].copy_from_slice(cs.as_bytes());
            tar.extend_from_slice(&h);
            if !matches!(typeflag, b'1' | b'2' | b'3' | b'4' | b'5' | b'6') {
                tar.extend_from_slice(body);
                let pad = padding_for(body.len() as u64);
                tar.resize(tar.len() + pad, 0);
            }
        }
        // Two zero blocks mark end-of-archive.
        tar.resize(tar.len() + BLOCK * 2, 0);
        gzip(&tar)
    }

    pub(crate) fn gzip(plain: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff];
        out.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(plain, 6));
        let mut crc = super::super::ttgeo::Crc::new();
        crc.update(plain);
        out.extend_from_slice(&crc.finish().to_le_bytes());
        out.extend_from_slice(&u32::try_from(plain.len()).unwrap_or(0).to_le_bytes());
        out
    }

    fn extract(gz: &[u8], max_out: u64) -> Result<Vec<u8>, String> {
        let mut tmp = tempfile::tempfile().unwrap();
        extract_mmdb_from_targz(gz, &mut tmp, max_out, 1024 * 1024 * 1024)?;
        let mut out = Vec::new();
        std::io::Seek::seek(&mut tmp, std::io::SeekFrom::Start(0)).unwrap();
        tmp.read_to_end(&mut out).unwrap();
        Ok(out)
    }

    // REQ: OBS-902 (T26.11) - refuses symlinks, hardlinks, FIFOs, device nodes, `..` segments,
    // absolute paths, backslashes, PAX `path=../`, multiple `.mmdb`, and missing `.mmdb`, while
    // extracting a valid MaxMind-layout `.tar.gz`.
    #[test]
    fn obs_902_geoip_tar_refuses_links_and_parent_paths() {
        let payload = b"fake-mmdb-bytes-0123456789";
        let good = make_tar_gz(&[
            ("GeoLite2-City_20261222/", b'5', "", b""),
            ("GeoLite2-City_20261222/LICENSE.txt", b'0', "", b"license"),
            (
                "GeoLite2-City_20261222/GeoLite2-City.mmdb",
                b'0',
                "",
                payload,
            ),
        ]);
        assert_eq!(extract(&good, 1024 * 1024).unwrap(), payload);

        // Symlink, hardlink, char dev, block dev, FIFO, and disguised linkname.
        for (label, tf, link) in [
            ("symlink", b'2', "/etc/passwd"),
            ("hardlink", b'1', "other.mmdb"),
            ("chrdev", b'3', ""),
            ("blkdev", b'4', ""),
            ("fifo", b'6', ""),
            ("disguised", b'0', "target.mmdb"),
        ] {
            let gz = make_tar_gz(&[("GeoLite2-City.mmdb", tf, link, payload)]);
            assert_eq!(
                extract(&gz, 1024 * 1024).unwrap_err(),
                "tar_unsafe_entry",
                "{label}"
            );
        }

        // Unsafe paths.
        for bad in [
            "../evil.mmdb",
            "dir/../../evil.mmdb",
            "/etc/evil.mmdb",
            "dir\\evil.mmdb",
            "C:/evil.mmdb",
        ] {
            let gz = make_tar_gz(&[(bad, b'0', "", payload)]);
            assert_eq!(
                extract(&gz, 1024 * 1024).unwrap_err(),
                "tar_unsafe_path",
                "{bad}"
            );
        }

        // PAX extended header with parent path traversal.
        let pax_val = "path=../escape.mmdb\n";
        let pax_rec = format!("{} {pax_val}", pax_val.len() + 3);
        let gz = make_tar_gz(&[
            ("PaxHeader", b'x', "", pax_rec.as_bytes()),
            ("safe.mmdb", b'0', "", payload),
        ]);
        assert_eq!(extract(&gz, 1024 * 1024).unwrap_err(), "tar_unsafe_path");

        // PAX extended header with linkpath= refused.
        let link_val = "linkpath=/etc/passwd\n";
        let link_rec = format!("{} {link_val}", link_val.len() + 3);
        let gz = make_tar_gz(&[
            ("PaxHeader", b'x', "", link_rec.as_bytes()),
            ("safe.mmdb", b'0', "", payload),
        ]);
        assert_eq!(extract(&gz, 1024 * 1024).unwrap_err(), "tar_unsafe_entry");

        // PAX global header (`g`) must not override a following entry's path.
        let global_val = "path=global.mmdb\n";
        let global_rec = format!("{} {global_val}", global_val.len() + 3);
        let gz_no_mmdb = make_tar_gz(&[
            ("pax_global_header", b'g', "", global_rec.as_bytes()),
            ("LICENSE.txt", b'0', "", b"license"),
        ]);
        assert_eq!(
            extract(&gz_no_mmdb, 1024 * 1024).unwrap_err(),
            "tar_no_mmdb"
        );
        let gz_with_mmdb = make_tar_gz(&[
            ("pax_global_header", b'g', "", global_rec.as_bytes()),
            ("GeoLite2-City.mmdb", b'0', "", payload),
        ]);
        assert_eq!(extract(&gz_with_mmdb, 1024 * 1024).unwrap(), payload);

        // Multiple `.mmdb` entries refused.
        let two = make_tar_gz(&[("a.mmdb", b'0', "", payload), ("b.mmdb", b'0', "", payload)]);
        assert_eq!(extract(&two, 1024 * 1024).unwrap_err(), "tar_multiple_mmdb");

        // No `.mmdb` entry refused.
        let none = make_tar_gz(&[("LICENSE.txt", b'0', "", b"license")]);
        assert_eq!(extract(&none, 1024 * 1024).unwrap_err(), "tar_no_mmdb");

        // Oversize `.mmdb` refused.
        assert_eq!(extract(&good, 10).unwrap_err(), "too_large");
    }
}
