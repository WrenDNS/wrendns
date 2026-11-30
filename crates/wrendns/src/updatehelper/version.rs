// SPDX-License-Identifier: AGPL-3.0-or-later
//! Versions as the helper reads them (REQ: OPS-903; design 4.2, 4.3): strict `MAJOR.MINOR.PATCH`
//! with an optional `-edge.N`, at most 40 characters, no leading zeros. Anything else does not
//! parse: in a request that is `bad_request`, in the stamp or the index `bad_version`. A release
//! sorts after every edge build of its version.

use super::VERSION_MAX_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Version {
    major: u64,
    minor: u64,
    patch: u64,
    /// The edge run, or `u64::MAX` for a release.
    run: u64,
}

fn number(s: &str) -> Option<u64> {
    let ok =
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    ok.then(|| s.parse().ok()).flatten()
}

impl Version {
    pub(crate) fn parse(s: &str) -> Option<Self> {
        if s.is_empty() || s.len() > VERSION_MAX_LEN {
            return None;
        }
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (s, None),
        };
        let mut parts = core.split('.');
        let (major, minor, patch) = (
            number(parts.next()?)?,
            number(parts.next()?)?,
            number(parts.next()?)?,
        );
        if parts.next().is_some() {
            return None;
        }
        let run = match pre {
            None => u64::MAX,
            Some(p) => {
                let n = number(p.strip_prefix("edge.")?)?;
                if n == u64::MAX {
                    return None;
                }
                n
            }
        };
        Some(Self {
            major,
            minor,
            patch,
            run,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ: OPS-903 — strict versions only; a release sorts after its edge builds.
    #[test]
    fn ops_903_versions_parse_strictly_and_sort() {
        for good in ["1.4.0", "0.0.1", "1.4.0-edge.12", "10.20.30"] {
            assert!(Version::parse(good).is_some(), "{good}");
        }
        for bad in [
            "",
            "1.4",
            "1.4.0.1",
            "01.4.0",
            "1.4.0-dev",
            "1.4.0-edge.",
            "1.4.0-edge.01",
            "v1.4.0",
            "1.4.0 ",
            "1.4.0-rc.1",
            &"1".repeat(41),
        ] {
            assert!(Version::parse(bad).is_none(), "{bad}");
        }
        let v = |s| Version::parse(s).unwrap();
        assert!(v("1.4.0-edge.12") < v("1.4.0-edge.13"));
        assert!(v("1.4.0-edge.99") < v("1.4.0"));
        assert!(v("1.4.0") < v("1.4.1-edge.1"));
        assert!(v("1.9.0") < v("1.10.0"));
    }
}
