//! Crash-safe `fsync`-ordered atomic writes, POSIX `flock(2)` locking,
//! bounded metadata reads, and deterministic crash-injection hooks.

use crate::hash::bytes_to_hex;
use crate::{Error, Result};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Explicit durability boundaries where deterministic fault injection or
/// synchronized `SIGKILL` crash tests may halt execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CrashPoint {
    AfterPackWriteBeforeFsync,
    AfterPackFsyncBeforeRename,
    AfterPackRenameBeforeDirFsync,
    AfterDictFsyncBeforeRename,
    AfterSnapshotFsyncBeforeRename,
    AfterSnapshotRenameBeforeDirFsync,
    AfterManifestWriteBeforeFsync,
    AfterManifestFsyncBeforeRename,
    AfterCurrentFsyncBeforeRename,
    AfterCurrentRenameBeforeDirFsync,
    BeforeUnlinkRetired(usize),
    AfterUnlinkRetired(usize),
}

/// Optional fault-injection callback invoked at every durability boundary.
pub trait CrashHook: Send + Sync {
    fn on_point(&self, point: CrashPoint) -> Result<()>;
}

/// Production zero-overhead no-op crash hook.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopCrashHook;

impl CrashHook for NoopCrashHook {
    #[inline]
    fn on_point(&self, _point: CrashPoint) -> Result<()> {
        Ok(())
    }
}

/// Generate a collision-free 16-character lowercase hex nonce from OS entropy.
pub fn generate_nonce() -> Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
    Ok(bytes_to_hex(&bytes))
}

/// Open a directory read-only and call `sync_all()` (`fsync(dir_fd)`).
pub fn sync_dir(dir: &Path) -> Result<()> {
    let d = File::open(dir)?;
    d.sync_all()?;
    Ok(())
}

/// Create a unique same-directory temp file via `create_new(true)` (O_CREAT|O_EXCL).
///
/// Uses `.tmp-<kind>-<pid>-<16-hex>` so a prior crash never causes an `EEXIST` wedge.
pub fn create_unique_temp(dir: &Path, kind: &str) -> Result<(File, PathBuf)> {
    let pid = std::process::id();
    for _ in 0..8 {
        let nonce = generate_nonce()?;
        let path = dir.join(format!(".tmp-{kind}-{pid}-{nonce}"));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((file, path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Err(Error::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "failed to create unique temporary file after retries",
    )))
}

/// Optional crash-injection points during [`atomic_write_file`].
#[derive(Debug, Default, Clone, Copy)]
pub struct WriteCrashPoints {
    pub before_fsync: Option<CrashPoint>,
    pub before_rename: Option<CrashPoint>,
    pub before_dir_fsync: Option<CrashPoint>,
}

/// Write `bytes` atomically to `dir/final_name` using `create_new` temp file ->
/// `sync_all()` -> `rename()` -> `sync_dir(dir)`, invoking optional failpoint hooks.
pub fn atomic_write_file(
    dir: &Path,
    final_name: &str,
    kind: &str,
    bytes: &[u8],
    points: WriteCrashPoints,
    hook: &dyn CrashHook,
) -> Result<PathBuf> {
    let (mut file, tmp_path) = create_unique_temp(dir, kind)?;
    let final_path = dir.join(final_name);

    let write_res = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.flush()?;
        if let Some(cp) = points.before_fsync {
            hook.on_point(cp)?;
        }
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);

    if let Some(cp) = points.before_rename {
        hook.on_point(cp)?;
    }

    fs::rename(&tmp_path, &final_path)?;

    if let Some(cp) = points.before_dir_fsync {
        hook.on_point(cp)?;
    }

    sync_dir(dir)?;
    Ok(final_path)
}

/// Read a file bounded strictly to `max_bytes`, failing closed on oversized inputs.
pub fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(Error::Corruption(format!(
            "file {} exceeds maximum allowed size of {} bytes",
            path.display(),
            max_bytes
        )));
    }
    Ok(buf)
}

/// Advisory repository file lock implemented via POSIX `flock(2)`.
///
/// Uses `flock(2)` (never `fcntl` record locks, which break across dup/close in
/// the same process) and never unlinks `<repo>/LOCK`.
pub struct RepoLock {
    file: File,
}

impl RepoLock {
    /// Acquire a blocking shared (`LOCK_SH`) advisory lock.
    pub fn shared(lock_path: &Path) -> Result<Self> {
        Self::acquire(lock_path, libc::LOCK_SH)
    }

    /// Acquire a blocking exclusive (`LOCK_EX`) advisory lock.
    pub fn exclusive(lock_path: &Path) -> Result<Self> {
        Self::acquire(lock_path, libc::LOCK_EX)
    }

    /// Attempt a non-blocking exclusive (`LOCK_EX | LOCK_NB`) advisory lock.
    pub fn try_exclusive(lock_path: &Path) -> Result<Option<Self>> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)?;
        loop {
            // SAFETY: valid file descriptor owned by `file`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                return Ok(Some(Self { file }));
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN)
            {
                return Ok(None);
            }
            return Err(Error::Io(err));
        }
    }

    fn acquire(lock_path: &Path, op: libc::c_int) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)?;
        loop {
            // SAFETY: valid file descriptor owned by `file`.
            let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
            if rc == 0 {
                return Ok(Self { file });
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(Error::Io(err));
        }
    }
}

impl Drop for RepoLock {
    fn drop(&mut self) {
        // SAFETY: valid file descriptor owned by `self.file`.
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn segment_cstring(seg: &str) -> Result<CString> {
    if seg.is_empty() || seg == "." || seg == ".." || seg.contains('/') || seg.contains('\0') {
        return Err(Error::PathTraversal(format!(
            "invalid path segment {seg:?}"
        )));
    }
    CString::new(seg).map_err(|_| Error::PathTraversal("path segment contains NUL".into()))
}

/// Open a directory with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`,
/// rejecting symlinks and non-directories without path-resolution races.
pub fn open_dir_nofollow(path: &Path) -> Result<OwnedFd> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| Error::PathTraversal("path contains NUL byte".into()))?;
    // SAFETY: `cpath` is NUL-terminated; return value checked before wrapping in OwnedFd.
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
            return Err(Error::PathTraversal(format!(
                "refusing symlink or non-directory at {}",
                path.display()
            )));
        }
        return Err(Error::Io(err));
    }
    // SAFETY: `fd >= 0` is a freshly opened owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Descend one validated directory segment anchored at `parent_fd` via `mkdirat`
/// (when `create == true`) + `openat(O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
pub fn open_subdir_at(parent: &OwnedFd, segment: &str, create: bool) -> Result<OwnedFd> {
    let cseg = segment_cstring(segment)?;
    if create {
        // SAFETY: `parent` is a valid directory fd and `cseg` is NUL-terminated.
        let rc = unsafe { libc::mkdirat(parent.as_raw_fd(), cseg.as_ptr(), 0o755) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(Error::Io(err));
            }
        }
    }
    // SAFETY: `parent` is a valid directory fd and `cseg` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            cseg.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
            return Err(Error::PathTraversal(format!(
                "refusing to traverse symlink or non-directory segment {segment:?}"
            )));
        }
        return Err(Error::Io(err));
    }
    // SAFETY: `fd >= 0` is a freshly opened owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Atomically create a new regular file anchored at `parent_fd` via
/// `openat(O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC)` and apply
/// exact permissions via `fchmod` on the open descriptor (zero symlink TOCTOU).
pub fn create_file_at_nofollow(parent: &OwnedFd, leaf: &str, safe_mode: u32) -> Result<File> {
    let cleaf = segment_cstring(leaf)?;
    let mode = safe_mode & 0o777;
    // SAFETY: `parent` is a valid directory fd and `cleaf` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            cleaf.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(Error::PathTraversal(format!(
                "refusing to create through symlink {leaf:?}"
            )));
        }
        if err.raw_os_error() == Some(libc::EEXIST) {
            // Check whether the pre-existing entry is a symlink via fstatat(AT_SYMLINK_NOFOLLOW).
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let st_rc = unsafe {
                libc::fstatat(
                    parent.as_raw_fd(),
                    cleaf.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if st_rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
                return Err(Error::PathTraversal(format!(
                    "refusing to write through pre-existing symlink {leaf:?}"
                )));
            }
        }
        return Err(Error::Io(err));
    }
    // SAFETY: `fd >= 0` is a freshly opened owned file descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    // Apply exact permissions via fchmod(fd) (overrides process umask safely on fd, never by path).
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    Ok(file)
}

/// Open a regular file anchored at `parent_fd` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
/// and verify via `fstat` that it is a regular file (rejecting symlinks and FIFOs without hanging).
pub fn open_regular_file_at_nofollow(parent: &OwnedFd, leaf: &str) -> Result<(File, u32)> {
    let cleaf = segment_cstring(leaf)?;
    // SAFETY: `parent` is a valid directory fd and `cleaf` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            cleaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(Error::PathTraversal(format!(
                "symlink rejected during ingest: {leaf:?}"
            )));
        }
        return Err(Error::Io(err));
    }
    // SAFETY: `fd >= 0` is a freshly opened owned file descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(Error::PathTraversal(format!(
            "non-regular file rejected during ingest: {leaf:?}"
        )));
    }
    Ok((file, meta.permissions().mode() & 0o777))
}

/// Unlink a leaf entry anchored at `parent_fd` (never traverses swapped parent symlinks).
pub fn unlink_at(parent: &OwnedFd, leaf: &str) {
    if let Ok(cleaf) = segment_cstring(leaf) {
        // SAFETY: `parent` is a valid directory fd and `cleaf` is NUL-terminated.
        unsafe {
            let _ = libc::unlinkat(parent.as_raw_fd(), cleaf.as_ptr(), 0);
        }
    }
}
