// SPDX-License-Identifier: AGPL-3.0-or-later
//! The helper's eight units, embedded in the binary (REQ: OPS-903; ADR-1124 points 1 and 9,
//! design 4.1 and 4.10): the two sockets, the two socket-activated services, the recovery service
//! and its timer, and the restart service and its timer that the sockets' `OnFailure=` starts
//! (units version 3, ADR-1125 point 30), with [`super::UNITS_VERSION`]. Only root writes them (`wrendns update-helper
//! install`, T43.3); the helper never writes a unit file. The command lines of `serve`,
//! `serve-job` and `recover` are fixed for every units version, so a newer units file never
//! calls `wrendns.prev` with an argument it does not know.

use std::path::Path;

/// The placeholder for the install prefix in the embedded copies.
pub(crate) const PREFIX_MARK: &str = "@PREFIX@";

/// Each unit's file name and its embedded text.
pub(crate) const UNITS: [(&str, &str); 8] = [
    (
        "wrendns-update.socket",
        include_str!("../../../../deploy/systemd/wrendns-update.socket"),
    ),
    (
        "wrendns-update@.service",
        include_str!("../../../../deploy/systemd/wrendns-update@.service"),
    ),
    (
        "wrendns-update-job.socket",
        include_str!("../../../../deploy/systemd/wrendns-update-job.socket"),
    ),
    (
        "wrendns-update-job@.service",
        include_str!("../../../../deploy/systemd/wrendns-update-job@.service"),
    ),
    (
        "wrendns-update-recover.service",
        include_str!("../../../../deploy/systemd/wrendns-update-recover.service"),
    ),
    (
        "wrendns-update-recover.timer",
        include_str!("../../../../deploy/systemd/wrendns-update-recover.timer"),
    ),
    // REQ: OPS-903 (ADR-1125 point 30) — units version 3: the restart of a socket systemd
    // stopped for its trigger limit, started by the sockets' `OnFailure=`.
    (
        "wrendns-update-restart.service",
        include_str!("../../../../deploy/systemd/wrendns-update-restart.service"),
    ),
    (
        "wrendns-update-restart.timer",
        include_str!("../../../../deploy/systemd/wrendns-update-restart.timer"),
    ),
];

/// The units with `prefix` (`/usr/local`, without `/bin`) in place of the placeholder.
pub(crate) fn render(prefix: &Path) -> Vec<(&'static str, String)> {
    let p = prefix.display().to_string();
    let p = p.trim_end_matches('/');
    UNITS
        .iter()
        .map(|(name, text)| (*name, text.replace(PREFIX_MARK, p)))
        .collect()
}

/// The values of `key=` lines in a unit's text, in order (comments skipped).
pub(crate) fn values<'a>(text: &'a str, key: &str) -> Vec<&'a str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#') && !l.starts_with(';'))
        .filter_map(|l| l.split_once('='))
        .filter(|(k, _)| k.trim() == key)
        .map(|(_, v)| v.trim())
        .collect()
}
