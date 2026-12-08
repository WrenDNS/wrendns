// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9b, ADR-1118 point 4 and note (c); design `docs/design/cmdb-companion.md`
//! section 3.3) — `[cmdb_feed]`: the observation feed the CMDB companion pulls. Off by default:
//! with no companion paired the producer does not run and the ring holds nothing. It runs on the
//! node `[discovery]` designates (the named node, else the primary or the standalone node), even
//! when `[discovery]` and `[cmdb]` are off. A shared section, edited through the admin-only
//! `cmdb_feed` kind (no agent scope writes it). It follows ADR-1005 section 12: names are hashed at
//! privacy level 1, and `enabled = true` is a validation error at level 2 and above.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// REQ: DSC-918 — `ring_mib`: smallest.
pub const RING_MIN_MIB: u32 = 1;
/// REQ: DSC-918 — `ring_mib`: largest.
pub const RING_MAX_MIB: u32 = 16;
/// REQ: DSC-918 — `ring_mib`: default (design section 3.3; owner question 4).
pub const RING_DEFAULT_MIB: u32 = 2;

fn d_ring() -> u32 {
    RING_DEFAULT_MIB
}

/// REQ: DSC-918 — the observation feed (`[cmdb_feed]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct CmdbFeedConfig {
    /// Turn the observation feed on, for a paired CMDB companion. Off by default: nothing is
    /// produced and nothing is kept. It sends device names and addresses, so it cannot be on at
    /// `telemetry.qlog.privacy_level` 2 or 3 (at 1 names are hashed).
    pub enabled: bool,
    /// The memory the producer keeps unread observations in, in MiB (1 to 16). When it is full
    /// the oldest go and the companion takes a snapshot. Nothing is written to disk.
    #[serde(default = "d_ring")]
    pub ring_mib: u32,
}

impl Default for CmdbFeedConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ring_mib: RING_DEFAULT_MIB,
        }
    }
}

impl CmdbFeedConfig {
    /// True when the section is left at its defaults (it is then not serialized, CLU-010).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Loader};

    fn load(toml: &str) -> Result<Config, Vec<crate::ConfigError>> {
        Loader::new().toml_str("t", toml).load().map(|l| l.config)
    }

    /// REQ: DSC-918 — off by default, a 2 MiB ring, and not serialized at its defaults (CLU-010).
    #[test]
    fn dsc_918_feed_is_off_by_default() {
        let c = Config::default();
        assert!(!c.cmdb_feed.enabled);
        assert_eq!(c.cmdb_feed.ring_mib, 2);
        assert!(c.cmdb_feed.is_default());
        let v = serde_json::to_value(&c).unwrap();
        assert!(
            v.get("cmdb_feed").is_none(),
            "a default section is left out"
        );
    }

    /// REQ: DSC-918 — the section round-trips, `ring_mib` is checked against 1 to 16, and an
    /// unknown key is refused.
    #[test]
    fn dsc_918_feed_settings_are_checked() {
        let c = load("[cmdb_feed]\nenabled = true\nring_mib = 16\n").unwrap();
        assert!(c.cmdb_feed.enabled);
        assert_eq!(c.cmdb_feed.ring_mib, 16);
        let back: CmdbFeedConfig = toml::from_str(&toml::to_string(&c.cmdb_feed).unwrap()).unwrap();
        assert_eq!(back, c.cmdb_feed);
        for bad in ["0", "17"] {
            let errs = load(&format!("[cmdb_feed]\nring_mib = {bad}\n")).unwrap_err();
            assert!(
                errs.iter()
                    .any(|e| e.to_string().contains("cmdb_feed.ring_mib")),
                "{bad}: {errs:?}"
            );
        }
        assert!(load("[cmdb_feed]\nunknown = 1\n").is_err());
    }

    /// REQ: DSC-918 (ADR-1005 section 12, ADR-1118 note (c);
    /// `dsc_918_feed_follows_privacy_levels`, its configuration half) — `enabled` is a validation
    /// error at privacy level 2 and 3 and allowed at 0 and 1.
    #[test]
    fn dsc_918_feed_follows_privacy_levels() {
        for level in [2, 3] {
            let errs = load(&format!(
                "[telemetry.qlog]\nprivacy_level = {level}\n[cmdb_feed]\nenabled = true\n"
            ))
            .unwrap_err();
            assert!(
                errs.iter()
                    .any(|e| e.to_string().contains("cmdb_feed.enabled")),
                "{level}: {errs:?}"
            );
            // Off is fine at any level.
            load(&format!(
                "[telemetry.qlog]\nprivacy_level = {level}\n[cmdb_feed]\nring_mib = 4\n"
            ))
            .unwrap();
        }
        for level in [0, 1] {
            load(&format!(
                "[telemetry.qlog]\nprivacy_level = {level}\n[cmdb_feed]\nenabled = true\n"
            ))
            .unwrap();
        }
    }
}
