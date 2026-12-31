// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-924 (T36.16c; spec/14 §6.5; ADR-1174, ADR-1192) — the text of a filter list for the cloud, by
//! the hash that the newest view names. Nothing else can be asked for: no name, no address, no
//! file. The stored file goes as it is, one zstd frame, read as it is sent.
//!
//! Before a file is offered it is read once, a block at a time: for its own hash, and to see that it
//! holds the text that the view names. So a list whose file was replaced in between, or put there by
//! somebody else, never goes under the hash of another one.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::Path;
use std::sync::Arc;

use ring::digest::{Context, SHA256};
use wrendns_cluster::net::Cluster;
use wrendns_filter::fetch::{ListSpec, Store};
use wrendns_tunnel::cloud::{ListBlobRequest, MAX_LIST_BYTES};

use super::view_send;
use crate::http::Sources;

pub(crate) const OFFERED: &str = "list_offered";
const UNKNOWN: &str = "list_unknown";
const CHANGED: &str = "list_changed";
pub(crate) const UNAVAILABLE: &str = "list_unavailable";
const LIMIT: &str = "list_limit";
pub(crate) const SYNC_OFF: &str = "sync_off";

/// The same text goes at most once in this time (§6.5 "Bounds").
pub(crate) const SAME_SECS: u64 = 600;
const DAY_SECS: u64 = 86_400;
/// What goes in 24 hours at most, as it travels.
pub(crate) const DAY_BYTES: u64 = 512 << 20;
/// How soon to ask again while another list is on its way.
const BUSY_SECS: u32 = 60;
/// The largest window of a frame that the cloud takes: 8 MiB.
const WINDOW_LOG: u32 = 23;

/// What went lately, in this process.
#[derive(Debug, Default)]
pub(crate) struct Limits {
    /// By the text's hash.
    last: HashMap<[u8; 32], u64>,
    /// When, and how many bytes.
    sent: VecDeque<(u64, u64)>,
    /// The object that was offered last, by its own hash.
    pub(crate) offered: Option<[u8; 32]>,
    /// The node unlinks or stops its tunnel: no text goes from now on.
    pub(crate) stopped: bool,
}

impl Limits {
    /// Whether `bytes` of the text `sha` may go at `now`, or in how many seconds.
    pub(crate) fn room(&mut self, sha: &[u8; 32], bytes: u64, now: u64) -> Result<(), u32> {
        // A time that is still to come is from a clock that was wrong.
        let recent = |at: u64, span: u64| now.checked_sub(at).is_some_and(|d| d < span);
        self.last.retain(|_, at| recent(*at, SAME_SECS));
        self.sent.retain(|(at, _)| recent(*at, DAY_SECS));
        let left = |at: u64, span: u64| u32::try_from((at + span).saturating_sub(now)).unwrap_or(1);
        if let Some(at) = self.last.get(sha) {
            return Err(left(*at, SAME_SECS).max(1));
        }
        let mut total: u64 = self.sent.iter().map(|(_, n)| n).sum::<u64>() + bytes;
        for (at, n) in &self.sent {
            if total <= DAY_BYTES {
                break;
            }
            total -= n;
            if total <= DAY_BYTES {
                return Err(left(*at, DAY_SECS).max(1));
            }
        }
        if total <= DAY_BYTES {
            Ok(())
        } else {
            Err(u32::try_from(DAY_SECS).unwrap_or(u32::MAX))
        }
    }

    pub(crate) fn note(&mut self, sha: [u8; 32], bytes: u64, now: u64) {
        self.last.insert(sha, now);
        self.sent.push_back((now, bytes));
    }
}

/// An open file that holds the text that was asked for.
#[derive(Debug)]
pub(crate) struct Offer {
    pub(crate) file: File,
    /// The hash of the text, as the view names it.
    pub(crate) text: [u8; 32],
    /// Of the file, as it travels.
    pub(crate) sha256: [u8; 32],
    pub(crate) size: u64,
}

/// The answer to one request.
#[derive(Debug)]
pub(crate) enum Answer {
    Offer(Offer),
    /// The code, and after how many seconds to ask again (0: with the next view).
    No(&'static str, u32),
}

/// Reads through, and takes the hash and the size of what it reads.
struct Hashed<R>(R, Context, u64);

impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buf)?;
        self.1.update(buf.get(..n).unwrap_or_default());
        self.2 += n as u64;
        Ok(n)
    }
}

fn digest(c: Context) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(c.finish().as_ref());
    out
}

/// `file` when it is one frame of the text with this hash and size; `None` when it is another text.
/// It holds a block and the frame's window, whatever the list's size.
pub(super) fn open_as(mut file: File, text: &[u8; 32], size: u64) -> io::Result<Option<Offer>> {
    let mut raw = Hashed(&mut file, Context::new(&SHA256), 0);
    let mut out = Context::new(&SHA256);
    let mut seen = 0u64;
    {
        let buffered = io::BufReader::with_capacity(64 * 1024, &mut raw);
        let mut frame = zstd::stream::read::Decoder::with_buffer(buffered)?.single_frame();
        frame.window_log_max(WINDOW_LOG)?;
        let mut block = vec![0; 64 * 1024];
        loop {
            let n = frame.read(&mut block)?;
            if n == 0 {
                break;
            }
            seen += n as u64;
            if seen > size {
                return Ok(None);
            }
            out.update(block.get(..n).unwrap_or_default());
        }
        // One frame and nothing behind it.
        if frame.finish().read(&mut block)? != 0 {
            return Ok(None);
        }
    }
    let (sha256, sent) = (digest(raw.1), raw.2);
    if digest(out) != *text || seen != size || sent > MAX_LIST_BYTES {
        return Ok(None);
    }
    file.rewind()?;
    Ok(Some(Offer {
        file,
        text: *text,
        sha256,
        size: sent,
    }))
}

/// The answer to `req`. `busy`: another list is on its way. Reads files: call on a blocking thread.
pub(crate) fn answer(
    src: &Sources,
    cluster: &Arc<Cluster>,
    req: &ListBlobRequest,
    limits: &std::sync::Mutex<Limits>,
    busy: bool,
    now: u64,
) -> Result<Answer, String> {
    let cfg = src.config.load_full();
    let state = view_send::load(src, cluster)?;
    let view = state.and_then(|s| s.view).filter(|v| v.off.is_none());
    let Some(view) = view.filter(|_| cfg.cloud.sync.enabled) else {
        return Ok(Answer::No(SYNC_OFF, 0));
    };
    let Ok(text) = <[u8; 32]>::try_from(req.source_sha256.as_slice()) else {
        return Ok(Answer::No(UNKNOWN, 0));
    };
    if view.newest.is_none() {
        return Ok(Answer::No(UNKNOWN, 0));
    }
    // The policy or a text is another one than in the view: the next version's view follows.
    let Some(named) = view_send::newest(src, cluster, &view)? else {
        return Ok(Answer::No(CHANGED, 0));
    };
    let Some(list) = named.lists.iter().find(|l| l.source_sha256 == text) else {
        return Ok(Answer::No(UNKNOWN, 0));
    };
    let room = |bytes| {
        let mut l = limits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        l.room(&text, bytes, now)
    };
    if busy {
        return Ok(Answer::No(LIMIT, BUSY_SECS));
    }
    // Before the file is read at all.
    if let Err(wait) = room(0) {
        return Ok(Answer::No(LIMIT, wait));
    }
    let store = Store::open(Path::new(cfg.node.data_dir.as_str())).map_err(|e| e.to_string())?;
    // A promoted member names the text by its snapshot, and has none until it fetched the list.
    let Ok(file) = store.open_stored(&list.name) else {
        return Ok(Answer::No(UNAVAILABLE, 0));
    };
    let offer = match open_as(file, &text, list.size) {
        Ok(Some(o)) => o,
        Ok(None) => {
            // The newest text, when it is the list's own, is a change; anything else is not here.
            let own = ListSpec::from_config(&wrendns_config::categories::expand_lists(&cfg))
                .iter()
                .any(|l| l.name == list.name && l.source.key() == store.load_meta(&l.name).source);
            return Ok(Answer::No(if own { CHANGED } else { UNAVAILABLE }, 0));
        }
        Err(e) => {
            tracing::warn!(list = %list.name, "cloud: the stored list cannot be read: {e}");
            return Ok(Answer::No(UNAVAILABLE, 0));
        }
    };
    if let Err(wait) = room(offer.size) {
        return Ok(Answer::No(LIMIT, wait));
    }
    // It counts when it is offered: the caller looks once more before that.
    Ok(Answer::Offer(offer))
}
