// SPDX-License-Identifier: AGPL-3.0-or-later
//! The accounts the helper relies on (REQ: OPS-903; ADR-1124 points 2 and 5, design 4.1 and
//! 4.9): the node's user, whose uid alone is served on the sockets, and `wrendns-upd`, the
//! unprivileged user of the fetch and test children. Both are read from root's `/etc/passwd`
//! and `/etc/group` through the trust walk (owned by root, not writable by group or others), and
//! never from a name service: an account the files do not name, or name twice, is not used.
//! `wrendns-upd` is checked, not only found, at every serve and install: uid 0, the node's uid
//! or group, another account's uid, gid 0, a login shell or a home it could write is
//! `unsafe_user`.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use super::{Code, Helper, Paths, Refusal};

/// The node's user and group (`wrendns.service`'s `User=` and `Group=` as `install.sh` writes
/// them).
pub(crate) const NODE_USER: &str = "wrendns";
pub(crate) const NODE_GROUP: &str = "wrendns";
/// REQ: OPS-903 (design 4.9, owner decision D8) — the children's system user.
pub(crate) const UPD_USER: &str = "wrendns-upd";
/// The largest account file read (larger is refused).
const FILE_MAX: u64 = 4 * 1024 * 1024;

/// One line of `/etc/passwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Passwd {
    pub(crate) name: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) home: String,
    pub(crate) shell: String,
}

/// One line of `/etc/group`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Group {
    pub(crate) name: String,
    pub(crate) gid: u32,
    pub(crate) members: Vec<String>,
}

/// The uid and gid a child drops to (supplementary groups are always dropped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Account {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// The two account files, parsed. A line that does not parse is skipped, as the C library
/// skips it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Users {
    pub(crate) passwd: Vec<Passwd>,
    pub(crate) groups: Vec<Group>,
}

pub(crate) fn parse_passwd(text: &str) -> Vec<Passwd> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() != 7 || f[0].is_empty() || f[0].starts_with(['+', '-', '#']) {
                return None;
            }
            Some(Passwd {
                name: f[0].to_owned(),
                uid: f[2].parse().ok()?,
                gid: f[3].parse().ok()?,
                home: f[5].to_owned(),
                shell: f[6].to_owned(),
            })
        })
        .collect()
}

pub(crate) fn parse_group(text: &str) -> Vec<Group> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() != 4 || f[0].is_empty() || f[0].starts_with(['+', '-', '#']) {
                return None;
            }
            Some(Group {
                name: f[0].to_owned(),
                gid: f[2].parse().ok()?,
                members: f[3]
                    .split(',')
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .map(str::to_owned)
                    .collect(),
            })
        })
        .collect()
}

impl Users {
    /// The one entry named `name`; none, or two, is an error.
    pub(crate) fn user(&self, name: &str) -> Result<&Passwd, String> {
        let mut it = self.passwd.iter().filter(|p| p.name == name);
        match (it.next(), it.next()) {
            (Some(p), None) => Ok(p),
            (None, _) => Err(format!("the user {name} does not exist in /etc/passwd")),
            (Some(_), Some(_)) => Err(format!("/etc/passwd names the user {name} twice")),
        }
    }

    fn group(&self, name: &str) -> Result<Option<&Group>, String> {
        let mut it = self.groups.iter().filter(|g| g.name == name);
        match (it.next(), it.next()) {
            (g, None) => Ok(g),
            (_, Some(_)) => Err(format!("/etc/group names the group {name} twice")),
        }
    }

    /// REQ: OPS-903 (ADR-1124 point 2) — the node's uid, the only peer the sockets serve.
    pub(crate) fn node_uid(&self) -> Result<u32, String> {
        let n = self.user(NODE_USER)?;
        if n.uid == 0 {
            return Err(format!("the user {NODE_USER} has uid 0"));
        }
        Ok(n.uid)
    }
}

/// REQ: OPS-903 (design 4.9) — a shell that allows no login: `nologin` or `false`, by an
/// absolute path.
fn no_login_shell(shell: &str) -> bool {
    shell.starts_with('/')
        && matches!(
            Path::new(shell).file_name().and_then(|n| n.to_str()),
            Some("nologin" | "false")
        )
}

/// REQ: OPS-903 (ADR-1124 point 5; design 4.9) — `wrendns-upd` as the children may use it:
/// not uid 0, not the node's uid, no other account's uid (`kill -KILL -1` as that uid would
/// reach it), not gid 0 or the node's group (by primary group or membership), no login shell,
/// and no home it could write (`root` is where `home` is looked up: `/`, or a test's
/// directory). Anything else is the reason it is unsafe.
pub(crate) fn check_upd(users: &Users, root: &Path) -> Result<Account, String> {
    let u = users.user(UPD_USER)?;
    let node = users.user(NODE_USER)?;
    if u.uid == 0 {
        return Err(format!("{UPD_USER} has uid 0"));
    }
    if u.uid == node.uid {
        return Err(format!("{UPD_USER} has the uid of {NODE_USER}"));
    }
    if users
        .passwd
        .iter()
        .any(|p| p.uid == u.uid && p.name != UPD_USER)
    {
        return Err(format!("another account shares the uid of {UPD_USER}"));
    }
    if u.gid == 0 {
        return Err(format!("{UPD_USER}'s primary group is gid 0"));
    }
    let node_group = users.group(NODE_GROUP)?;
    let in_node_group = u.gid == node.gid
        || node_group.is_some_and(|g| u.gid == g.gid || g.members.iter().any(|m| m == UPD_USER));
    if in_node_group {
        return Err(format!("{UPD_USER} is in the group {NODE_GROUP}"));
    }
    if !no_login_shell(&u.shell) {
        return Err(format!("{UPD_USER} has a login shell"));
    }
    if home_writable(u, root) {
        return Err(format!("{UPD_USER} has a home it could write"));
    }
    Ok(Account {
        uid: u.uid,
        gid: u.gid,
    })
}

/// The home exists and is the user's own, or writable by its group or by others.
fn home_writable(u: &Passwd, root: &Path) -> bool {
    if u.home.is_empty() || !u.home.starts_with('/') {
        return !u.home.is_empty();
    }
    let path: PathBuf = root.join(u.home.trim_start_matches('/'));
    match std::fs::metadata(&path) {
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
        Ok(m) => {
            let mode = m.mode();
            m.uid() == u.uid || mode & 0o002 != 0 || (mode & 0o020 != 0 && m.gid() == u.gid)
        }
    }
}

/// The account files through the trust walk; a file the walk refuses, or one missing, is an
/// error.
pub(crate) fn read(paths: &Paths) -> Result<Users, String> {
    let read = |p: &Path| -> Result<String, String> {
        let bytes = super::trust::read_file(&paths.trust_root, paths.owner, p, FILE_MAX)?
            .ok_or_else(|| format!("{} does not exist", p.display()))?;
        String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8", p.display()))
    };
    Ok(Users {
        passwd: parse_passwd(&read(&paths.passwd)?),
        groups: parse_group(&read(&paths.group)?),
    })
}

impl Helper<'_> {
    /// REQ: OPS-903 (design 4.5, 4.9) — `unsafe_user` unless `wrendns-upd` passes
    /// [`check_upd`].
    pub(crate) fn check_user(&self) -> Result<Account, Refusal> {
        read(&self.paths)
            .and_then(|u| check_upd(&u, &self.paths.trust_root))
            .map_err(|why| {
                Refusal::new(
                    Code::UnsafeUser,
                    format!("{why}: run sudo wrendns update-helper install"),
                )
            })
    }
}
