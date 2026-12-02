//! REQ: OBS-003 (`spec/06` §4, review 04-05) — the key privacy level 1 hashes names with.
//!
//! An unkeyed hash let anyone holding a level-1 log confirm a guessed name by hashing it. Each
//! node keeps a random key in `<data_dir>/privacy.key` (owner-only); in a cluster the primary
//! publishes its key with every version and the other nodes adopt it, so names hash the same
//! everywhere and shipped logs group with the primary's.

use std::io;
use std::path::{Path, PathBuf};

use tracing::{info, warn};

fn path(data_dir: &Path) -> PathBuf {
    data_dir.join("privacy.key")
}

fn parse(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.trim();
    if hex.len() != 64 {
        return None;
    }
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(key)
}

fn write(data_dir: &Path, hex: &str) -> io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::create_dir_all(data_dir)?;
    let tmp = data_dir.join("privacy.key.tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(hex.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(tmp, path(data_dir))
}

/// REQ: OBS-003, DSC-918 (T31.9b seventh review; ADR-1118 note (m)) - this node's key as hex: the
/// key in use, which is the one the primary publishes, so members hash as the primary does. A key
/// in use that is not stored yet (held in memory while the data directory could not be written) is
/// stored now when it can be, never replaced by a new one. Before a key is in use: the stored key,
/// or a new one made and stored.
pub(crate) fn current_hex(data_dir: &Path) -> Option<String> {
    let in_use = IN_USE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .0;
    let Some(key) = in_use else {
        return stored_or_new(data_dir);
    };
    let hex = wrendns_api::auth::crypto::hex(&key);
    let stored = std::fs::read_to_string(path(data_dir)).ok();
    if stored.as_deref().map(str::trim) != Some(hex.as_str())
        && let Err(e) = write(data_dir, &hex)
    {
        warn!("privacy key: can't store the key in use: {e}");
    }
    Some(hex)
}

/// The stored key as hex, creating one on first use.
fn stored_or_new(data_dir: &Path) -> Option<String> {
    if let Some(k) = std::fs::read_to_string(path(data_dir))
        .ok()
        .filter(|s| parse(s).is_some())
    {
        return Some(k.trim().to_owned());
    }
    let key: [u8; 32] = rand::random();
    let hex = wrendns_api::auth::crypto::hex(&key);
    match write(data_dir, &hex) {
        Ok(()) => Some(hex),
        Err(e) => {
            warn!("privacy key: can't store it: {e}");
            None
        }
    }
}

/// The key in use, and how many different keys have been put in use (the generation).
static IN_USE: std::sync::Mutex<(Option<[u8; 32]>, u64)> = std::sync::Mutex::new((None, 0));

/// Hashes level-1 names with `key` from now on; a key other than the one in use raises the
/// generation ([`key_generation`]).
fn use_key(key: [u8; 32]) {
    // REQ: DSC-918 (T31.9b eighth review) - in tests, a key put in use by the node's own code (a
    // server starting, a member adopting a primary's key) waits for any test that holds the key
    // lock, so a test comparing labels never sees the key change under it.
    #[cfg(test)]
    let _key = (!HOLDS_KEY_LOCK.with(std::cell::Cell::get)).then(|| {
        TEST_KEY_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    });
    let mut g = IN_USE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if g.0 != Some(key) {
        g.0 = Some(key);
        g.1 = g.1.saturating_add(1);
        wrendns_telemetry::event::set_privacy_key(key);
    }
}

/// REQ: DSC-918 (T31.9b sixth review) - which key level-1 names are hashed with: it changes only
/// when another key is put in use (a member adopting the primary's), so the CMDB's observation
/// feed starts a new epoch then, as for a change of level.
pub(crate) fn key_generation() -> u64 {
    IN_USE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .1
}

/// Loads (or creates) this node's key and hashes level-1 names with it from now on. When no key
/// can be stored, a random key held in memory is used (T31.9b sixth review): an unkeyed hash would
/// let anyone holding a level-1 label confirm a guessed name; the cost is that labels change at
/// the next start.
pub(crate) fn init(data_dir: &Path) {
    if let Some(k) = stored_or_new(data_dir).as_deref().and_then(parse) {
        use_key(k);
    } else {
        warn!(
            "privacy key unavailable: level-1 names are hashed with a key held in memory until the next start"
        );
        use_key(rand::random());
    }
}

/// Adopts the cluster's key from the primary's manifest: stored, and used from now on.
pub(crate) fn adopt(data_dir: &Path, hex: &str) {
    let Some(key) = parse(hex) else {
        warn!("privacy key from the primary isn't 32 bytes of hex: ignored");
        return;
    };
    if stored_or_new(data_dir).as_deref() == Some(hex.trim()) {
        use_key(key);
        return;
    }
    if let Err(e) = write(data_dir, hex.trim()) {
        warn!("privacy key: can't store the cluster's: {e}");
    }
    use_key(key);
    info!("privacy key: using the cluster's (level-1 names now hash as on the primary)");
}

/// The key is process-wide: a test that sets it and a test that hashes names with it must not
/// run at the same time (they did, and the hashing test failed now and then).
/// Take it with [`test_key_lock`]: the node's own code that puts a key in use (a server starting, a
/// member adopting the primary's key) waits for it too (T31.9b eighth review).
#[cfg(test)]
pub(crate) static TEST_KEY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
thread_local! {
    /// Whether this thread holds [`TEST_KEY_LOCK`] through [`test_key_lock`], so a key it puts in
    /// use itself does not wait for its own lock.
    static HOLDS_KEY_LOCK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// [`TEST_KEY_LOCK`], held until dropped on the thread that took it.
#[cfg(test)]
pub(crate) struct TestKeyGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl Drop for TestKeyGuard {
    fn drop(&mut self) {
        HOLDS_KEY_LOCK.with(|h| h.set(false));
    }
}

/// REQ: DSC-918 (T31.9b eighth review) - takes the process-wide key lock for a test that hashes
/// names (or sets the key) and compares the labels with output made later.
#[cfg(test)]
pub(crate) fn test_key_lock() -> TestKeyGuard {
    let lock = TEST_KEY_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    HOLDS_KEY_LOCK.with(|h| h.set(true));
    TestKeyGuard { _lock: lock }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: OBS-003 (review 04-05) — a node makes its key once and keeps it; a replica adopts
    /// the primary's; nonsense is ignored.
    #[test]
    fn obs_003_privacy_key_is_made_once_and_adopted_from_the_primary() {
        let _key = test_key_lock();
        let dir = tempfile::tempdir().unwrap();
        let first = current_hex(dir.path()).unwrap();
        assert_eq!(first.len(), 64);
        assert_eq!(
            current_hex(dir.path()).as_deref(),
            Some(first.as_str()),
            "kept"
        );
        let primary = "ab".repeat(32);
        adopt(dir.path(), &primary);
        assert_eq!(current_hex(dir.path()), Some(primary.clone()));
        adopt(dir.path(), "not hex");
        assert_eq!(current_hex(dir.path()), Some(primary), "nonsense ignored");
    }

    /// REQ: OBS-003, DSC-918 (T31.9b sixth review) - when no key can be stored, level-1 names are
    /// still hashed with a key (one held in memory), never unkeyed; putting another key in use
    /// raises the generation the observation feed starts a new epoch on, the same key does not.
    #[test]
    fn obs_003_without_a_stored_key_names_are_still_keyed() {
        let _key = test_key_lock();
        let before = IN_USE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0;
        // A data directory under a file: nothing can be stored there, even as root.
        let file = tempfile::NamedTempFile::new().unwrap();
        let bad = file.path().join("data");
        assert!(stored_or_new(&bad).is_none());
        let g0 = key_generation();
        init(&bad);
        assert_eq!(key_generation(), g0 + 1, "a key is in use");
        // REQ: DSC-918 (T31.9b seventh review) - the key the primary publishes is the key in use,
        // while it cannot be stored and once it can (stored then, never a new one made).
        let hex_in_use = wrendns_api::auth::crypto::hex(
            &IN_USE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0
                .unwrap(),
        );
        assert_eq!(current_hex(&bad).as_deref(), Some(hex_in_use.as_str()));
        let writable = tempfile::tempdir().unwrap();
        assert_eq!(
            current_hex(writable.path()).as_deref(),
            Some(hex_in_use.as_str()),
            "published as in use"
        );
        assert_eq!(
            std::fs::read_to_string(path(writable.path())).unwrap(),
            hex_in_use,
            "and stored, not replaced by a new key"
        );
        assert_eq!(key_generation(), g0 + 1, "publishing changes no key");
        let name = b"\x05annas\x00";
        assert_ne!(
            wrendns_telemetry::event::hidden_name(name),
            wrendns_telemetry::event::hidden_name_with(None, name),
            "never the unkeyed hash"
        );
        let in_use = IN_USE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
            .unwrap();
        use_key(in_use);
        assert_eq!(
            key_generation(),
            g0 + 1,
            "the same key: the same generation"
        );
        if let Some(k) = before {
            use_key(k);
        }
    }
}
