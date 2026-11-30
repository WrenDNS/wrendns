// SPDX-License-Identifier: AGPL-3.0-or-later
//! Opening what root trusts (REQ: OPS-903; ADR-1124 points 3 and 6, design 4.3 and 4.6 step 0).
//! A path is opened one component at a time from the trust root (`/`), each with `O_NOFOLLOW`,
//! and each opened descriptor is checked with `fstat`: owned by root, not writable by group or
//! others, a directory or a regular file, never a link. A file that exists and fails a check is
//! untrusted; only a missing file (or directory) reads as missing. Every later step in the
//! directory goes through the checked directory descriptor (`openat`, `renameat`, `linkat`,
//! `unlinkat`), so no path is resolved again after it was checked.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Component, Path};

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

/// A directory opened through the trust walk.
#[derive(Debug)]
pub(crate) struct Dir {
    fd: OwnedFd,
    path: std::path::PathBuf,
}

/// What a check found wrong, as a sentence (`config_untrusted`, `unsafe_prefix`).
pub(crate) type Untrusted = String;

fn describe(path: &Path, e: Errno) -> Untrusted {
    match e {
        Errno::LOOP | Errno::NOTDIR => format!("{} is a link or not a directory", path.display()),
        _ => format!("{} cannot be opened: {e}", path.display()),
    }
}

/// Checks an opened descriptor: owner, no group or other write, and the kind.
pub(crate) fn check_fd(fd: impl AsFd, path: &Path, owner: u32, dir: bool) -> Result<(), Untrusted> {
    let st = rustix::fs::fstat(fd).map_err(|e| describe(path, e))?;
    let kind = FileType::from_raw_mode(st.st_mode);
    let want = if dir {
        FileType::Directory
    } else {
        FileType::RegularFile
    };
    if kind != want {
        return Err(format!(
            "{} is not a {}",
            path.display(),
            if dir { "directory" } else { "regular file" }
        ));
    }
    if st.st_uid != owner {
        return Err(format!("{} is not owned by root", path.display()));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(format!(
            "{} is writable by its group or by others",
            path.display()
        ));
    }
    Ok(())
}

fn names(root: &Path, path: &Path) -> Result<Vec<std::ffi::OsString>, Untrusted> {
    if !path.is_absolute() {
        return Err(format!("{} is not an absolute path", path.display()));
    }
    let rel = path
        .strip_prefix(root)
        .map_err(|_| format!("{} is outside {}", path.display(), root.display()))?;
    rel.components()
        .map(|c| match c {
            Component::Normal(n) => Ok(n.to_os_string()),
            _ => Err(format!("{} is not a plain path", path.display())),
        })
        .collect()
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Opens `dir` from `root` down, checking every directory. `Ok(None)`: a component is missing.
pub(crate) fn open_dir(root: &Path, owner: u32, dir: &Path) -> Result<Option<Dir>, Untrusted> {
    let parts = names(root, dir)?;
    let fd = rustix::fs::open(root, DIR_FLAGS, Mode::empty()).map_err(|e| describe(root, e))?;
    check_fd(&fd, root, owner, true)?;
    let mut cur = Dir {
        fd,
        path: root.to_path_buf(),
    };
    for name in parts {
        let path = cur.path.join(&name);
        match rustix::fs::openat(&cur.fd, name.as_os_str(), DIR_FLAGS, Mode::empty()) {
            Ok(fd) => {
                check_fd(&fd, &path, owner, true)?;
                cur = Dir { fd, path };
            }
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(describe(&path, e)),
        }
    }
    Ok(Some(cur))
}

/// REQ: OPS-903 — reads a file the helper trusts: every directory above it and the file itself
/// checked, at most `max` bytes. `Ok(None)`: it does not exist.
pub(crate) fn read_file(
    root: &Path,
    owner: u32,
    path: &Path,
    max: u64,
) -> Result<Option<Vec<u8>>, Untrusted> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(format!("{} is not a file path", path.display()));
    };
    let Some(dir) = open_dir(root, owner, parent)? else {
        return Ok(None);
    };
    let Some(mut f) = dir.open_checked(name, owner)? else {
        return Ok(None);
    };
    let mut out = Vec::new();
    (&mut f)
        .take(max + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("{} cannot be read: {e}", path.display()))?;
    if out.len() as u64 > max {
        return Err(format!("{} is larger than {max} bytes", path.display()));
    }
    Ok(Some(out))
}

impl Dir {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The directory's own mode bits.
    pub(crate) fn mode(&self) -> std::io::Result<u32> {
        Ok(rustix::fs::fstat(&self.fd)?.st_mode & 0o7777)
    }

    /// Opens (creating if needed) `name` for a lock, read-write, `O_NOFOLLOW`, mode `0600`.
    pub(crate) fn open_lock(&self, name: &str) -> std::io::Result<File> {
        let flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::openat(&self.fd, name, flags, Mode::from_raw_mode(0o600))?;
        Ok(File::from(fd))
    }

    /// Opens a subdirectory of this one through the same checks.
    pub(crate) fn sub(&self, name: &str, owner: u32) -> Result<Option<Dir>, Untrusted> {
        let path = self.path.join(name);
        match rustix::fs::openat(&self.fd, name, DIR_FLAGS, Mode::empty()) {
            Ok(fd) => {
                check_fd(&fd, &path, owner, true)?;
                Ok(Some(Dir { fd, path }))
            }
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(describe(&path, e)),
        }
    }

    /// Opens `name` read-only with `O_NOFOLLOW` (and `O_NONBLOCK`, so a FIFO cannot hang the
    /// helper) and checks it. `Ok(None)`: it does not exist.
    pub(crate) fn open_checked(&self, name: &OsStr, owner: u32) -> Result<Option<File>, Untrusted> {
        let path = self.path.join(name);
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        match rustix::fs::openat(&self.fd, name, flags, Mode::empty()) {
            Ok(fd) => {
                check_fd(&fd, &path, owner, false)?;
                Ok(Some(File::from(fd)))
            }
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(describe(&path, e)),
        }
    }

    /// Opens `name` read-only with `O_NOFOLLOW`, unchecked (for hashing a binary).
    pub(crate) fn open_read(&self, name: &str) -> std::io::Result<Option<File>> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        match rustix::fs::openat(&self.fd, name, flags, Mode::empty()) {
            Ok(fd) => Ok(Some(File::from(fd))),
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Removes `name` if it is there; a link is removed, never followed.
    pub(crate) fn unlink(&self, name: &str) -> std::io::Result<()> {
        match rustix::fs::unlinkat(&self.fd, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Creates `name` new (`O_CREAT|O_EXCL|O_NOFOLLOW`) with `mode`, after removing whatever
    /// had the name.
    pub(crate) fn create_new(&self, name: &str, mode: u32) -> std::io::Result<File> {
        self.unlink(name)?;
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::openat(&self.fd, name, flags, Mode::from_raw_mode(mode))?;
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(mode))?;
        Ok(File::from(fd))
    }

    pub(crate) fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
        rustix::fs::renameat(&self.fd, from, &self.fd, to).map_err(Into::into)
    }

    pub(crate) fn link(&self, from: &str, to: &str) -> std::io::Result<()> {
        rustix::fs::linkat(&self.fd, from, &self.fd, to, AtFlags::empty()).map_err(Into::into)
    }

    pub(crate) fn sync(&self) -> std::io::Result<()> {
        rustix::fs::fsync(&self.fd).map_err(Into::into)
    }

    pub(crate) fn exists(&self, name: &str) -> bool {
        rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW).is_ok()
    }

    /// Fail closed: false only when nothing has the name (`ENOENT`); a link, or any other
    /// error reading it (`EACCES`, `EIO`), counts as there.
    pub(crate) fn present(&self, name: &OsStr) -> bool {
        self.presence(name) != Some(false)
    }

    /// Whether something has the name: `None` when that cannot be read (an error other than
    /// `ENOENT`).
    pub(crate) fn presence(&self, name: &OsStr) -> Option<bool> {
        match rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Some(true),
            Err(Errno::NOENT) => Some(false),
            Err(_) => None,
        }
    }

    /// Free bytes for an unprivileged writer in this directory's file system.
    pub(crate) fn free_space(&self) -> std::io::Result<u64> {
        let s = rustix::fs::fstatvfs(&self.fd)?;
        Ok(s.f_bavail.saturating_mul(s.f_frsize))
    }

    /// Writes `data` to `name` atomically: a new temporary name in this directory, `fsync`, a
    /// rename over `name`, and the directory's `fsync`.
    pub(crate) fn write_atomic(&self, name: &str, data: &[u8], mode: u32) -> std::io::Result<()> {
        let tmp = format!(".{name}.tmp");
        let mut f = self.create_new(&tmp, mode)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        self.rename(&tmp, name)?;
        self.sync()
    }

    /// Copies `from` to a new `to` (mode `mode`), `fsync`ed: the fallback when a link is not
    /// possible.
    pub(crate) fn copy_new(&self, from: &str, to: &str, mode: u32) -> std::io::Result<()> {
        let Some(mut src) = self.open_read(from)? else {
            return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        };
        let mut dst = self.create_new(to, mode)?;
        std::io::copy(&mut src, &mut dst)?;
        dst.sync_all()
    }
}

/// SHA-256 of an opened file, read to its end.
pub(crate) fn hash_file(mut f: File) -> std::io::Result<String> {
    use std::fmt::Write as _;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    Ok(ctx
        .finish()
        .as_ref()
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        }))
}

/// True when `a` and `b` are the same file (device and inode).
pub(crate) fn same_file(a: &File, b: &File) -> std::io::Result<bool> {
    let (a, b) = (rustix::fs::fstat(a)?, rustix::fs::fstat(b)?);
    Ok(a.st_dev == b.st_dev && a.st_ino == b.st_ino)
}

/// REQ: OPS-903 (ADR-1124 point 3) — whether a configuration file at `path` is there, by the
/// trust walk: a directory above it that fails the walk counts as there (so reading it
/// refuses with the walk's reason), as does any error other than "not found".
pub(crate) fn present(root: &Path, owner: u32, path: &Path) -> bool {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return true;
    };
    match open_dir(root, owner, parent) {
        Err(_) => true,
        Ok(None) => false,
        Ok(Some(d)) => d.present(name),
    }
}

/// The mode bits of an opened file.
pub(crate) fn mode_of(f: &File) -> std::io::Result<u32> {
    Ok(rustix::fs::fstat(f)?.st_mode & 0o7777)
}
