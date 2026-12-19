// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Low-level safe descriptor-relative filesystem helpers for the
//! trusted-list cache.
//!
//! On Unix, directory and file accesses anchor to a validated directory
//! descriptor opened with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, files
//! open with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` before `fstat` checks
//! (so a FIFO cannot block before type validation), owner UID and
//! owner-only permissions are checked on opened handles using symbolic
//! `rustix::fs::Mode` flags, directory enumeration reads directly from
//! the validated descriptor, and directory sync errors propagate to the
//! caller.
//!
//! On Windows, `FILE_FLAG_OPEN_REPARSE_POINT` prevents following final
//! symlinks/reparse points; full DACL and ancestor reparse-point checks
//! require Windows security APIs outside safe `std`.

use std::fs::File;
#[cfg(not(unix))]
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Write as _};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use rustix::fs::{AtFlags, Dir, Mode, OFlags, fchmod, fstat, open, openat, renameat, unlinkat};
#[cfg(unix)]
use rustix::process::geteuid;

/// File extension of a staging file being written.
const TEMPORARY_EXTENSION: &str = "tmp";
/// Maximum exclusive-create attempts before failing closed on staging-path
/// collisions.
pub(super) const MAX_TEMP_ATTEMPTS: usize = 8;
/// Owner-only directory permissions (`u=rwx,go=`).
#[cfg(unix)]
pub(super) const DIR_MODE_FLAGS: Mode = Mode::RWXU;
/// Owner-only file permissions (`u=rw,go=`).
#[cfg(unix)]
pub(super) const FILE_MODE_FLAGS: Mode = Mode::RUSR.union(Mode::WUSR);
/// All POSIX access bits (`a=rwx`).
#[cfg(unix)]
pub(super) const ACCESS_BITS: Mode = Mode::RWXU.union(Mode::RWXG).union(Mode::RWXO);
/// Group and other POSIX access bits (`go=rwx`).
#[cfg(unix)]
const GROUP_AND_OTHER_BITS: Mode = Mode::RWXG.union(Mode::RWXO);
/// Win32 `FILE_FLAG_OPEN_REPARSE_POINT` (`CreateFileW`).
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// Win32 `FILE_FLAG_BACKUP_SEMANTICS` (`CreateFileW`), required to open a
/// directory handle on Windows.
#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

/// Build the sibling staging path for `path` with `suffix`.
pub(super) fn temporary_path(path: &Path, suffix: &str) -> PathBuf {
    path.with_extension(format!("{TEMPORARY_EXTENSION}.{suffix}"))
}

/// Build the sibling staging filename for `name` with `suffix`.
fn temporary_name(name: &str, suffix: &str) -> String {
    let path = Path::new(name);
    let temp = temporary_path(path, suffix);
    temp.file_name().and_then(|s| s.to_str()).map_or_else(
        || format!("{name}.{TEMPORARY_EXTENSION}.{suffix}"),
        str::to_owned,
    )
}

/// Open and validate the cache directory; when `create` is true, create it
/// with owner-only permissions first and normalize its mode via `fchmod`.
#[cfg(unix)]
pub(super) fn open_dir(directory: &Path, create: bool) -> io::Result<File> {
    if create && !directory.exists() {
        create_dir_all_owner_only(directory)?;
    }
    let fd = open(
        directory,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let file = File::from(fd);
    let stat = fstat(&file).map_err(io::Error::from)?;
    let mode = Mode::from_raw_mode(stat.st_mode);
    if stat.st_uid != geteuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cache directory is not owned by the effective user",
        ));
    }
    if create {
        if mode.intersection(ACCESS_BITS) != DIR_MODE_FLAGS {
            fchmod(&file, DIR_MODE_FLAGS).map_err(io::Error::from)?;
        }
    } else if !mode.intersection(GROUP_AND_OTHER_BITS).is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cache directory grants group or other access",
        ));
    }
    Ok(file)
}

/// Recursively create missing directories with owner-only mode (`u=rwx,go=`).
#[cfg(unix)]
fn create_dir_all_owner_only(directory: &Path) -> io::Result<()> {
    let Some(parent) = directory.parent() else {
        return Ok(());
    };
    if !parent.as_os_str().is_empty() && !parent.exists() {
        create_dir_all_owner_only(parent)?;
    }
    match rustix::fs::mkdir(directory, DIR_MODE_FLAGS) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => Ok(()),
        Err(err) => Err(io::Error::from(err)),
    }
}

#[cfg(not(unix))]
pub(super) fn open_dir(directory: &Path, create: bool) -> io::Result<File> {
    if create {
        fs::create_dir_all(directory)?;
    }
    let meta = fs::symlink_metadata(directory)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cache directory must be a real directory, not a symlink",
        ));
    }
    #[cfg(windows)]
    {
        let mut options = OpenOptions::new();
        options.read(true);
        options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
        options.open(directory)
    }
    #[cfg(not(windows))]
    {
        File::open(directory)
    }
}

/// Enumerate sorted filenames inside the validated directory matching
/// `extension`, rejecting non-UTF-8 matching filenames.
#[cfg(unix)]
pub(super) fn list_sorted_filenames_with_ext(
    dir: &File,
    _directory: &Path,
    extension: &str,
) -> io::Result<Vec<String>> {
    let iter_fd = openat(
        dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let reader = Dir::read_from(iter_fd).map_err(io::Error::from)?;
    let mut names = Vec::new();
    for entry in reader {
        let entry = entry.map_err(io::Error::from)?;
        let raw = entry.file_name().to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        let suffix = format!(".{extension}");
        if raw.ends_with(suffix.as_bytes()) {
            let text = core::str::from_utf8(raw)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 cache file"))?;
            names.push(text.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

#[cfg(not(unix))]
pub(super) fn list_sorted_filenames_with_ext(
    _dir: &File,
    directory: &Path,
    extension: &str,
) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        if Path::new(&name)
            .extension()
            .is_some_and(|ext| ext == extension)
        {
            let text = name.to_str().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 cache file")
            })?;
            names.push(text.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

/// Open and exclusively lock `name` inside the validated cache directory.
#[cfg(unix)]
pub(super) fn open_and_lock(dir: &File, _directory: &Path, name: &str) -> io::Result<File> {
    let fd = openat(
        dir,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        FILE_MODE_FLAGS,
    )
    .map_err(io::Error::from)?;
    let file = File::from(fd);
    verify_regular_owner(&file, true)?;
    file.lock()?;
    Ok(file)
}

#[cfg(not(unix))]
pub(super) fn open_and_lock(_dir: &File, directory: &Path, name: &str) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(windows)]
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = options.open(directory.join(name))?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cache lock path is not a regular file",
        ));
    }
    file.lock()?;
    Ok(file)
}

/// Open and acquire a shared reader lock on `name` if it already exists,
/// preventing concurrent generation cleanup from deleting entries mid-read.
pub(super) fn try_open_shared_lock(
    dir: &File,
    directory: &Path,
    name: &str,
) -> io::Result<Option<File>> {
    let Some(file) = open_regular_readonly(dir, directory, name)? else {
        return Ok(None);
    };
    file.lock_shared()?;
    Ok(Some(file))
}

/// Read regular non-symlink entry `name` capped at `max_bytes`.
pub(super) fn read_entry_bounded(
    dir: &File,
    directory: &Path,
    name: &str,
    max_bytes: usize,
) -> io::Result<Option<Vec<u8>>> {
    let Some(file) = open_regular_readonly(dir, directory, name)? else {
        return Ok(None);
    };
    let limit = u64::try_from(max_bytes)
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "size limit overflow"))?;
    let mut out = Vec::new();
    file.take(limit).read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cache entry exceeds size bound",
        ));
    }
    Ok(Some(out))
}

#[cfg(unix)]
fn open_regular_readonly(dir: &File, _directory: &Path, name: &str) -> io::Result<Option<File>> {
    match openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let file = File::from(fd);
            verify_regular_owner(&file, false)?;
            Ok(Some(file))
        }
        Err(error) => {
            let io_error = io::Error::from(error);
            if io_error.kind() == io::ErrorKind::NotFound {
                Ok(None)
            } else {
                Err(io_error)
            }
        }
    }
}

#[cfg(not(unix))]
fn open_regular_readonly(_dir: &File, directory: &Path, name: &str) -> io::Result<Option<File>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    match options.open(directory.join(name)) {
        Ok(file) => {
            if !file.metadata()?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "cache entry is not a regular file",
                ));
            }
            Ok(Some(file))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Write `bytes` to `name` atomically relative to `dir` using exclusive
/// staging creation with bounded retries over `next_suffix`.
pub(super) fn write_entry_atomically_with_suffix<F>(
    dir: &File,
    directory: &Path,
    name: &str,
    bytes: &[u8],
    mut next_suffix: F,
) -> io::Result<()>
where
    F: FnMut() -> io::Result<String>,
{
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let suffix = next_suffix()?;
        let tmp_name = temporary_name(name, &suffix);
        let Some(mut file) = create_exclusive_staging(dir, directory, &tmp_name)? else {
            continue;
        };
        let written = (|| {
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            rename_and_sync(dir, directory, &tmp_name, name)
        })();
        if written.is_err() {
            let _removed = remove_entry(dir, directory, &tmp_name);
        }
        return written;
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate unique temporary file",
    ))
}

#[cfg(unix)]
fn create_exclusive_staging(
    dir: &File,
    _directory: &Path,
    tmp_name: &str,
) -> io::Result<Option<File>> {
    match openat(
        dir,
        tmp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        FILE_MODE_FLAGS,
    ) {
        Ok(fd) => {
            let file = File::from(fd);
            fchmod(&file, FILE_MODE_FLAGS).map_err(io::Error::from)?;
            Ok(Some(file))
        }
        Err(error) if is_retryable_temp_open_error(&io::Error::from(error)) => Ok(None),
        Err(error) => Err(io::Error::from(error)),
    }
}

#[cfg(not(unix))]
fn create_exclusive_staging(
    _dir: &File,
    directory: &Path,
    tmp_name: &str,
) -> io::Result<Option<File>> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(windows)]
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    match options.open(directory.join(tmp_name)) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn rename_and_sync(dir: &File, _directory: &Path, from: &str, to: &str) -> io::Result<()> {
    renameat(dir, from, dir, to).map_err(io::Error::from)?;
    sync_dir(dir)
}

#[cfg(not(unix))]
fn rename_and_sync(_dir: &File, directory: &Path, from: &str, to: &str) -> io::Result<()> {
    fs::rename(directory.join(from), directory.join(to))
}

/// Remove `name` from `dir`, treating `NotFound` as success.
#[cfg(unix)]
pub(super) fn remove_entry(dir: &File, _directory: &Path, name: &str) -> io::Result<()> {
    match unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) => Ok(()),
        Err(error) => {
            let io_error = io::Error::from(error);
            if io_error.kind() == io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(io_error)
            }
        }
    }
}

#[cfg(not(unix))]
pub(super) fn remove_entry(_dir: &File, directory: &Path, name: &str) -> io::Result<()> {
    match fs::remove_file(directory.join(name)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Synchronize directory metadata so renames and removals are durable.
#[cfg(unix)]
pub(super) fn sync_dir(dir: &File) -> io::Result<()> {
    dir.sync_all()
}

#[cfg(not(unix))]
pub(super) fn sync_dir(_dir: &File) -> io::Result<()> {
    Ok(())
}

/// Check that an opened file descriptor is a regular file owned by the
/// effective user with no group/other access bits.
#[cfg(unix)]
fn verify_regular_owner(file: &File, enforce_mode: bool) -> io::Result<()> {
    let stat = fstat(file).map_err(io::Error::from)?;
    let meta = file.metadata()?;
    let mode = Mode::from_raw_mode(stat.st_mode);
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cache entry is not a regular file",
        ));
    }
    if stat.st_uid != geteuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cache entry is not owned by the effective user",
        ));
    }
    if enforce_mode {
        if mode.intersection(ACCESS_BITS) != FILE_MODE_FLAGS {
            fchmod(file, FILE_MODE_FLAGS).map_err(io::Error::from)?;
        }
    } else if !mode.intersection(GROUP_AND_OTHER_BITS).is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cache entry grants group or other access",
        ));
    }
    Ok(())
}

/// Return whether an exclusive staging-file open error indicates a path
/// collision (existing file or symlink) that should retry with a fresh name.
#[cfg(unix)]
fn is_retryable_temp_open_error(error: &io::Error) -> bool {
    error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error())
        || error.kind() == io::ErrorKind::AlreadyExists
}
