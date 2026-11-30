// SPDX-License-Identifier: AGPL-3.0-or-later
//! The list of configuration files a node reads (REQ: OPS-006, OPS-903; ADR-1028, ADR-1124
//! point 3): every `-c` in order, else `WRENDNS_CONFIG`, else the default path, or the
//! pre-rename one while the new one does not exist. One function, used by the node itself
//! (`main.rs`, from its own command line and environment) and by the update helper (from
//! systemd's view of `wrendns.service`), so the helper reads the files the node reads.

use std::path::{Path, PathBuf};

/// The files, and whether the one chosen is the pre-rename default (the node warns about it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Resolved {
    pub(crate) files: Vec<PathBuf>,
    pub(crate) legacy: bool,
}

/// REQ: OPS-903 — `cli` are the `-c` files in order, `env_config` the `WRENDNS_CONFIG` the
/// process sees, `default` and `legacy` the default path and the pre-rename one, and `exists`
/// says whether a path exists.
pub(crate) fn resolve(
    cli: &[PathBuf],
    env_config: Option<&str>,
    default: &Path,
    legacy: &Path,
    exists: impl Fn(&Path) -> bool,
) -> Resolved {
    if !cli.is_empty() {
        return Resolved {
            files: cli.to_vec(),
            legacy: false,
        };
    }
    if let Some(p) = env_config {
        return Resolved {
            files: vec![PathBuf::from(p)],
            legacy: false,
        };
    }
    if exists(default) {
        return Resolved {
            files: vec![default.to_path_buf()],
            legacy: false,
        };
    }
    if exists(legacy) {
        return Resolved {
            files: vec![legacy.to_path_buf()],
            legacy: true,
        };
    }
    Resolved {
        files: Vec::new(),
        legacy: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEW: &str = "/etc/wrendns/wrendns.toml";
    const OLD: &str = "/etc/telltale/telltale.toml";

    // REQ: OPS-903, OPS-006 — the order of precedence the node and the helper share.
    #[test]
    fn ops_903_config_files_resolve_in_the_node_order() {
        let two = [PathBuf::from("/a.toml"), PathBuf::from("/b.toml")];
        let r = resolve(&two, Some("/env.toml"), NEW.as_ref(), OLD.as_ref(), |_| {
            true
        });
        assert_eq!(r.files, two);
        let r = resolve(&[], Some("/env.toml"), NEW.as_ref(), OLD.as_ref(), |_| true);
        assert_eq!(r.files, vec![PathBuf::from("/env.toml")]);
        let r = resolve(&[], None, NEW.as_ref(), OLD.as_ref(), |p| {
            p == Path::new(OLD)
        });
        assert_eq!(r.files, vec![PathBuf::from(OLD)]);
        assert!(r.legacy);
        let r = resolve(&[], None, NEW.as_ref(), OLD.as_ref(), |_| true);
        assert_eq!(r.files, vec![PathBuf::from(NEW)]);
        assert!(!r.legacy);
        let r = resolve(&[], None, NEW.as_ref(), OLD.as_ref(), |_| false);
        assert_eq!(r.files, Vec::<PathBuf>::new());
    }
}
