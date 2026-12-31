// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-903 (ADR-1232 point 13) - a node that was restored from a backup orders nothing until an admin
//! says so: the machine that the backup was made on may still run, and both would order the same names
//! and write the same records.
//!
//! The restore leaves a note in the data directory, as it does for the device names. A backup holds
//! neither the account key nor a certificate, so a restored node would otherwise order at its first
//! start. The note goes when an admin orders on this node, when the node has no entry, and when the
//! account key is there: only a cluster's primary can have sent it, so the node follows that one.

use std::path::{Path, PathBuf};

use super::store;
use crate::http::Sources;

const NOTE: &str = "certificates.restored";

/// Leaves the note in a data directory that is being restored.
pub(crate) fn mark(data_dir: &Path) -> std::io::Result<()> {
    std::fs::write(data_dir.join(NOTE), b"restored\n")
}

fn note(src: &Sources) -> PathBuf {
    Path::new(src.config.load().node.data_dir.as_str()).join(NOTE)
}

/// What an admin is asked on a restored node, before it orders anything.
pub(crate) fn asks(src: &Sources) -> Option<String> {
    (note(src).exists() && !src.secrets.exists(store::ACCOUNT)).then(|| {
        "this node was restored from a backup, and the machine it was made on may still order the same certificates: when that one is gone, use Renew now (or Order now of a companion), and this node orders all of them from then on".to_owned()
    })
}

/// An admin's yes: this node orders from here on.
pub(crate) fn confirm(src: &Sources) -> std::io::Result<()> {
    match std::fs::remove_file(note(src)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Removes a note that asks about nothing.
pub(super) fn settle(src: &Sources) {
    // A start-up hold hides the entries, and so does a fault in what is stored: only a node that
    // can read its stored entries knows that it has none.
    let none = || {
        src.config.load().certificate.is_empty()
            && src.unheld.load().is_none()
            && src.auth.get().is_some_and(|a| {
                (a.state().managed(crate::managed::CERTIFICATE)).is_ok_and(|r| r.is_empty())
            })
    };
    if note(src).exists()
        && (none() || src.secrets.exists(store::ACCOUNT))
        && let Err(e) = confirm(src)
    {
        tracing::warn!("the note of the restore can't be removed: {e}");
    }
}
