//! On-disk list sources: `<data_dir>/lists/<name>.src.zst` plus `<name>.meta.json`.
//!
//! REQ: FLT-004 — raw sources are kept (zstd) for offline recompiles and explain line lookups
//! (`spec/05` §3.4 step 1). Writes go to a temp file and are renamed into place, so a crash
//! never leaves a half-written source next to metadata that claims it's complete.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, PoisonError};

use serde::{Deserialize, Serialize};

/// zstd level for stored sources: fast enough for a Pi, ~4–5× smaller than raw lists.
pub(crate) const ZSTD_LEVEL: i32 = 3;

/// What we know about one list's stored source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ListMeta {
    /// The URL, path, or `inline` the stored content came from. A different source means
    /// the stored copy and validators no longer apply. A download that fails from a new source sets it
    /// too, and keeps the old content: [`Self::content_source`] says where that came from.
    pub source: String,
    /// REQ: CLD-924 (ADR-1192 point 2) — where the stored content came from. Set only when a download,
    /// a file or typed rules gave this very content, never by a failed or held one. Absent in what an
    /// older build stored: the content is then named to nobody until it is confirmed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_source: Option<String>,
    /// HTTP validators for conditional GETs, echoed back verbatim.
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    /// BLAKE3 of the raw (uncompressed) content.
    pub content_hash: Option<String>,
    /// REQ: CLD-924 (`spec/14` §6.5) — what WrenDNS Cloud is told of the same content. Absent in what an
    /// older build stored: [`Store::source_info`] then reads the text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub info: Option<SourceInfo>,
    /// Raw size and line count of the stored content.
    pub bytes: u64,
    pub lines: u64,
    /// Unix seconds.
    pub last_attempt: Option<u64>,
    /// Last time the source was confirmed current (a download, a 304, or an identical file).
    pub last_success: Option<u64>,
    /// Last time the content actually changed.
    pub last_changed: Option<u64>,
    /// The most recent failure, cleared on success.
    pub last_error: Option<String>,
    pub consecutive_failures: u32,
    /// REQ: FLT-004 (ADR-147) — the hash of a download held back for shrinking too much: the
    /// same content again is accepted.
    pub held_hash: Option<String>,
}

impl ListMeta {
    /// True when a usable stored source exists.
    pub fn has_content(&self) -> bool {
        self.content_hash.is_some()
    }

    /// True when the stored content is inline rules from the config. They're stored when the
    /// config changes and never fetched, so `last_success` doesn't age like a download's.
    pub fn is_inline(&self) -> bool {
        self.source.starts_with(INLINE_SOURCE_PREFIX)
    }
}

/// How [`ListMeta::source`] starts for inline rules (followed by the rules' hash).
pub(crate) const INLINE_SOURCE_PREFIX: &str = "inline:";

/// What [`Store::source_info`] read, by the file and the text's hash. Metadata of an older build keeps
/// none: it is read once in a run, not at every compile. A text with a given hash is always known by
/// the same.
static READ: LazyLock<Mutex<HashMap<(PathBuf, String), SourceInfo>>> =
    LazyLock::new(Mutex::default);

/// The `lists/` directory.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// Opens (and creates) `<data_dir>/lists`.
    pub fn open(data_dir: &Path) -> io::Result<Self> {
        let dir = data_dir.join("lists");
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn src_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.src.zst"))
    }

    /// Where a download is spooled before it replaces the stored source (REQ: FLT-901).
    pub(crate) fn spool_path(&self, name: &str) -> PathBuf {
        let mut p = self.src_path(name).into_os_string();
        p.push(".tmp");
        PathBuf::from(p)
    }

    fn meta_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.meta.json"))
    }

    /// Loads metadata; a missing or corrupt file means "never fetched" (and is logged by the
    /// caller as such), so a damaged data dir heals on the next refresh.
    pub fn load_meta(&self, name: &str) -> ListMeta {
        let Ok(text) = fs::read_to_string(self.meta_path(name)) else {
            return ListMeta::default();
        };
        let meta: ListMeta = serde_json::from_str(&text).unwrap_or_default();
        // Metadata that claims content we don't have is useless for conditional GETs.
        if meta.has_content() && !self.src_path(name).is_file() {
            return ListMeta {
                content_hash: None,
                content_source: None,
                info: None,
                etag: None,
                last_modified: None,
                ..meta
            };
        }
        meta
    }

    pub fn save_meta(&self, name: &str, meta: &ListMeta) -> io::Result<()> {
        let json = serde_json::to_vec_pretty(meta).map_err(io::Error::other)?;
        write_atomic(&self.meta_path(name), &json)
    }

    /// Stores new raw content (compressed) atomically.
    pub fn save_source(&self, name: &str, raw: &[u8]) -> io::Result<()> {
        let compressed = zstd::bulk::compress(raw, ZSTD_LEVEL)?;
        write_atomic(&self.src_path(name), &compressed)
    }

    /// Reads and decompresses a stored source.
    pub fn read_source(&self, name: &str) -> io::Result<Vec<u8>> {
        let file = fs::File::open(self.src_path(name))?;
        let mut out = Vec::new();
        zstd::stream::read::Decoder::new(file)?.read_to_end(&mut out)?;
        Ok(out)
    }

    /// The stored source as it is on disk, one zstd frame, opened: a refresh replaces the file and does
    /// not change the open one.
    pub fn open_stored(&self, name: &str) -> io::Result<fs::File> {
        fs::File::open(self.src_path(name))
    }

    /// REQ: CLD-924 — what is known of the stored text whose BLAKE3 is `content_hash`: what was kept with
    /// it, or read from the text, a block at a time. `None` when the text is another one, or cannot be
    /// read. Blocking.
    pub fn source_info(&self, name: &str, content_hash: &str) -> Option<SourceInfo> {
        let meta = self.load_meta(name);
        if let Some(info) = meta.info
            && meta.content_hash.as_deref() == Some(content_hash)
        {
            return Some(info);
        }
        let key = (self.src_path(name), content_hash.to_owned());
        let known = || READ.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(info) = known().get(&key) {
            return Some(info.clone());
        }
        let mut text = zstd::stream::read::Decoder::new(self.open_stored(name).ok()?).ok()?;
        let mut sums = Sums::default();
        let mut block = vec![0; 64 * 1024];
        loop {
            let n = text.read(&mut block).ok()?;
            if n == 0 {
                break;
            }
            sums.update(block.get(..n)?);
        }
        let (blake, info) = sums.finish();
        (blake == content_hash).then(|| {
            known().insert(key, info.clone());
            info
        })
    }

    /// Deletes stored files for lists no longer configured. Returns the names removed.
    pub fn prune(&self, keep: &[&str]) -> Vec<String> {
        let mut removed = Vec::new();
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return removed;
        };
        for entry in entries.flatten() {
            let file = entry.file_name();
            let Some(file) = file.to_str() else { continue };
            let Some(name) = file
                .strip_suffix(".src.zst")
                .or_else(|| file.strip_suffix(".meta.json"))
            else {
                continue;
            };
            if !keep.contains(&name) && fs::remove_file(entry.path()).is_ok() {
                removed.push(name.to_owned());
            }
        }
        removed.sort();
        removed.dedup();
        removed
    }
}

/// Write to `<path>.tmp`, fsync, rename over `path`.
fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// REQ: CLD-924 — a list's text as WrenDNS Cloud knows it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceInfo {
    /// SHA-256 of the raw text, hex.
    pub sha256: String,
    /// It has rules with `$client`, which name a device of this home.
    #[serde(default)]
    pub client_rules: bool,
}

impl SourceInfo {
    pub fn of(raw: &[u8]) -> Self {
        let mut sums = Sums::default();
        sums.update(raw);
        sums.finish().1
    }
}

/// What a list's text is known by, taken as it passes: BLAKE3, this program's own, and [`SourceInfo`].
pub(crate) struct Sums(blake3::Hasher, ring::digest::Context, ClientScan);

impl Default for Sums {
    fn default() -> Self {
        Self(
            blake3::Hasher::new(),
            ring::digest::Context::new(&ring::digest::SHA256),
            ClientScan::default(),
        )
    }
}

impl Sums {
    pub(crate) fn update(&mut self, data: &[u8]) {
        self.0.update(data);
        self.1.update(data);
        self.2.update(data);
    }

    pub(crate) fn finish(self) -> (String, SourceInfo) {
        use std::fmt::Write as _;
        let sha = self.1.finish();
        let sha256 = sha.as_ref().iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
        let info = SourceInfo {
            sha256,
            client_rules: self.2.found,
        };
        (self.0.finalize().to_hex().to_string(), info)
    }
}

/// Looks for `$client=` and `,client=` in a line that is no comment, across the pieces of a text.
#[derive(Default)]
struct ClientScan {
    found: bool,
    /// Something of this line was seen, and whether the line is a comment.
    begun: bool,
    comment: bool,
    /// How many bytes of the pattern the last ones were.
    at: usize,
}

impl ClientScan {
    fn update(&mut self, data: &[u8]) {
        if self.found {
            return;
        }
        for &b in data {
            if b == b'\n' {
                *self = Self::default();
                continue;
            }
            if !self.begun && !b.is_ascii_whitespace() {
                self.begun = true;
                self.comment = matches!(b, b'!' | b'#');
            }
            self.at = match b {
                b'$' | b',' => 1,
                _ if self.at > 0 && b"client=".get(self.at - 1) == Some(&b) => self.at + 1,
                _ => 0,
            };
            if self.at == 8 && !self.comment {
                self.found = true;
                return;
            }
        }
    }
}

/// BLAKE3 hex digest.
pub fn content_hash(raw: &[u8]) -> String {
    blake3::hash(raw).to_hex().to_string()
}

/// Lines as a parser would see them (a final line without `\n` counts).
#[allow(clippy::naive_bytecount)] // once per download; not worth a dependency
pub fn count_lines(raw: &[u8]) -> u64 {
    let n = raw.iter().filter(|&&b| b == b'\n').count() as u64;
    n + u64::from(raw.last().is_some_and(|&b| b != b'\n'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flt_004_source_round_trip_and_prune() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(tmp.path()).unwrap();
        let raw = b"ads.example.com\ntracker.example.net\n".repeat(100);
        store.save_source("a", &raw).unwrap();
        assert_eq!(store.read_source("a").unwrap(), raw);

        let meta = ListMeta {
            source: "https://example.com/a.txt".into(),
            etag: Some("\"v1\"".into()),
            content_hash: Some(content_hash(&raw)),
            bytes: raw.len() as u64,
            ..ListMeta::default()
        };
        store.save_meta("a", &meta).unwrap();
        assert_eq!(store.load_meta("a"), meta);

        store.save_source("b", b"x\n").unwrap();
        assert_eq!(store.prune(&["a"]), vec!["b".to_owned()]);
        assert!(store.read_source("b").is_err());
        assert!(store.read_source("a").is_ok());
    }

    #[test]
    fn flt_004_meta_without_source_drops_validators() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(tmp.path()).unwrap();
        let meta = ListMeta {
            source: "https://example.com/a.txt".into(),
            etag: Some("\"v1\"".into()),
            content_hash: Some("abc".into()),
            ..ListMeta::default()
        };
        store.save_meta("a", &meta).unwrap();
        let loaded = store.load_meta("a");
        assert_eq!(loaded.etag, None);
        assert!(!loaded.has_content());
        // Corrupt metadata reads as "never fetched".
        fs::write(store.dir().join("c.meta.json"), b"{not json").unwrap();
        assert_eq!(store.load_meta("c"), ListMeta::default());
    }

    #[test]
    fn line_counting() {
        assert_eq!(count_lines(b""), 0);
        assert_eq!(count_lines(b"a"), 1);
        assert_eq!(count_lines(b"a\nb\n"), 2);
        assert_eq!(count_lines(b"a\nb"), 2);
    }

    // REQ: CLD-924 (§6.5) — what is known of a text is of that text; what an older build did not keep is read
    // from it; and nothing is said of another text than the one that is asked for.
    #[test]
    fn cld_924_what_is_known_is_of_the_stored_text_and_of_no_other() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(tmp.path()).unwrap();
        let raw = b"||ads.example^\n".repeat(20_000);
        store.save_source("a", &raw).unwrap();
        let (blake, info) = (content_hash(&raw), SourceInfo::of(&raw));
        assert_eq!(store.source_info("a", &blake), Some(info.clone()));
        assert_eq!(store.source_info("a", &content_hash(b"x")), None);
        let kept = SourceInfo {
            sha256: "kept".into(),
            client_rules: true,
        };
        let mut meta = ListMeta {
            content_hash: Some(blake.clone()),
            info: Some(kept.clone()),
            ..ListMeta::default()
        };
        store.save_meta("a", &meta).unwrap();
        assert_eq!(store.source_info("a", &blake), Some(kept));
        // Kept for another text: not used.
        meta.content_hash = Some(content_hash(b"x"));
        store.save_meta("a", &meta).unwrap();
        assert_eq!(store.source_info("a", &blake), Some(info));
        assert_eq!(store.source_info("none", &blake), None);
    }

    // REQ: CLD-924 — a text of which nothing was kept is read once in a run: not again at every compile.
    #[test]
    fn cld_924_a_text_without_what_was_kept_is_read_once() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(tmp.path()).unwrap();
        let raw = b"||ads.example^\n".repeat(100);
        store.save_source("a", &raw).unwrap();
        let (blake, info) = (content_hash(&raw), SourceInfo::of(&raw));
        assert_eq!(store.source_info("a", &blake), Some(info.clone()));
        fs::remove_file(store.src_path("a")).unwrap();
        assert_eq!(store.source_info("a", &blake), Some(info));
    }

    // REQ: CLD-924 — a rule for a device is found wherever a piece of the text ends, and not in a comment.
    #[test]
    fn cld_924_a_rule_for_a_device_is_found_across_pieces() {
        let found = |t: &str, piece: usize| {
            let mut s = Sums::default();
            t.as_bytes().chunks(piece).for_each(|c| s.update(c));
            s.finish().1.client_rules
        };
        for piece in 1..12 {
            for yes in [
                "||a.example^$client=tv",
                "# x\n||a.example^$important,client=tv\n",
                "||b^\n||a^$$client=tv",
                "||a^,,client=tv",
            ] {
                assert!(found(yes, piece), "{yes} {piece}");
            }
            for no in [
                "! $client=x\n||a^",
                "  # ,client=x",
                "||client=.example^",
                "||a^$cli\nent=x",
                "||a^$clients=x",
            ] {
                assert!(!found(no, piece), "{no} {piece}");
            }
        }
    }
}
