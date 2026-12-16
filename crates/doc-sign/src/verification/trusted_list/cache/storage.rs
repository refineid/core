// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! On-disk cache directory storage, record encoding/decoding, and atomic
//! staging-file writes.

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use super::super::CachedList;
use crate::uri::Uri;
use refineid_cms::x509::DateTime;
use sha2::{Digest as _, Sha256};

/// File extension of one stored list.
pub(super) const LIST_EXTENSION: &str = "list";
/// File extension of a list being written.
const TEMPORARY_EXTENSION: &str = "tmp";
/// Random bytes appended to each staging file name so writers do not collide
/// on a predictable path.
const TEMP_SUFFIX_BYTES: usize = 8;
/// Maximum exclusive-create attempts before failing closed on staging-path
/// collisions.
pub(super) const MAX_TEMP_ATTEMPTS: usize = 8;
/// Zero fill byte used when initializing the random staging-suffix buffer.
const ZERO_BYTE: u8 = 0;
/// Win32 `FILE_FLAG_OPEN_REPARSE_POINT` (`CreateFileW`): prevents following a
/// symlink or reparse point (including a dangling symlink) when opening a
/// staging file exclusively on Windows.
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// The file holding when the lists were last fetched or tried.
const ATTEMPT_FILE: &str = "attempted-at";
/// Owner-only directory permissions, on Unix.
#[cfg(unix)]
pub(super) const DIRECTORY_MODE: u32 = 0o700;
/// Owner-only file permissions, on Unix.
#[cfg(unix)]
pub(super) const FILE_MODE: u32 = 0o600;

/// The record key of the list's location.
pub(super) const KEY_LOCATION: &str = "location";
/// The record key of the fetch time.
const KEY_FETCHED_AT: &str = "fetched-at";
/// The record key of the list's next update.
const KEY_NEXT_UPDATE: &str = "next-update";
/// The separator of a record key and its value.
pub(super) const KEY_SEPARATOR: &str = ": ";
/// The value of `next-update` for a closed list.
const NO_NEXT_UPDATE: &str = "-";
/// What ends the record, its last line and one blank line, and starts
/// the list's bytes.
const RECORD_END: &[u8] = b"\n\n";

/// The lists' cache directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListCache {
    /// The directory.
    directory: PathBuf,
}

impl ListCache {
    /// The cache in `directory`.
    #[must_use]
    pub const fn at(directory: PathBuf) -> Self {
        Self { directory }
    }

    /// Every stored record that reads; files that do not are skipped.
    ///
    /// When duplicate files on disk carry the same list location, only the
    /// record with the newest `fetched_at` is kept so an older stray file
    /// cannot shadow a newer list.
    #[must_use]
    pub fn load(&self) -> Vec<CachedList> {
        let Ok(entries) = fs::read_dir(&self.directory) else {
            return Vec::new();
        };
        let mut by_location: Vec<CachedList> = Vec::new();
        for record in entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == LIST_EXTENSION))
            .filter_map(|path| fs::read(path).ok())
            .filter_map(|bytes| decode(&bytes))
        {
            if let Some(existing) = by_location
                .iter_mut()
                .find(|entry| entry.location() == record.location())
            {
                if record.fetched_at() > existing.fetched_at() {
                    *existing = record;
                }
            } else {
                by_location.push(record);
            }
        }
        by_location
    }

    /// Replace the stored lists by `records`: each written atomically,
    /// then every stored list not among them removed.
    ///
    /// # Errors
    /// The I/O error of the first file that could not be written.
    pub fn store(&self, records: &[CachedList]) -> std::io::Result<()> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(DIRECTORY_MODE);
        builder.create(&self.directory)?;
        let mut kept = Vec::new();
        for record in records {
            let path = self.path_for(record.location());
            write_atomically(&path, &encode(record))?;
            kept.push(path);
        }
        for entry in fs::read_dir(&self.directory)?.filter_map(Result::ok) {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == LIST_EXTENSION) && !kept.contains(&path) {
                let _removed = fs::remove_file(path);
            }
        }
        Ok(())
    }

    /// Whether the cache holds no list file: a fetch into it is the
    /// first download.
    #[must_use]
    pub fn holds_no_list(&self) -> bool {
        fs::read_dir(&self.directory).map_or(true, |entries| {
            !entries.filter_map(Result::ok).any(|entry| {
                entry
                    .path()
                    .extension()
                    .is_some_and(|ext| ext == LIST_EXTENSION)
            })
        })
    }

    /// When a fetch was last tried into this cache, if one was and
    /// its record reads.
    pub(super) fn attempted_at(&self) -> Option<DateTime> {
        let bytes = fs::read(self.directory.join(ATTEMPT_FILE)).ok()?;
        core::str::from_utf8(&bytes).ok()?.trim().parse().ok()
    }

    /// Record that a fetch was tried at `now`.
    ///
    /// # Errors
    /// The I/O error of the write.
    pub(super) fn mark_attempt(&self, now: DateTime) -> std::io::Result<()> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(DIRECTORY_MODE);
        builder.create(&self.directory)?;
        write_atomically(
            &self.directory.join(ATTEMPT_FILE),
            now.to_string().as_bytes(),
        )
    }

    /// The file of the list at `location`: the SHA-256 of the location
    /// in lowercase hex.
    fn path_for(&self, location: &Uri) -> PathBuf {
        let name = hex::encode(Sha256::digest(location.to_string().as_bytes()));
        self.directory.join(name).with_extension(LIST_EXTENSION)
    }
}

/// The stored form of `record`.
fn encode(record: &CachedList) -> Vec<u8> {
    let next_update = record
        .next_update()
        .map_or_else(|| NO_NEXT_UPDATE.to_owned(), |due| due.to_string());
    let mut out = String::new();
    for (key, value) in [
        (KEY_LOCATION, record.location().to_string()),
        (KEY_FETCHED_AT, record.fetched_at().to_string()),
        (KEY_NEXT_UPDATE, next_update),
    ] {
        out.push_str(key);
        out.push_str(KEY_SEPARATOR);
        out.push_str(&value);
        out.push('\n');
    }
    out.push('\n');
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(record.bytes());
    bytes
}

/// The record `bytes` store, if they read.
fn decode(bytes: &[u8]) -> Option<CachedList> {
    let end = bytes
        .windows(RECORD_END.len())
        .position(|window| window == RECORD_END)?;
    let (head, rest) = bytes.split_at(end);
    let list = rest.get(RECORD_END.len()..)?.to_vec();
    let head = core::str::from_utf8(head).ok()?;
    let mut lines = head.lines().map(|line| line.split_once(KEY_SEPARATOR));
    let mut value = |key: &str| match lines.next() {
        Some(Some((found, value))) if found == key => Some(value),
        _ => None,
    };
    let location = Uri::parse(value(KEY_LOCATION)?.to_owned()).ok()?;
    let fetched_at = value(KEY_FETCHED_AT)?.parse().ok()?;
    let next_update = match value(KEY_NEXT_UPDATE)? {
        NO_NEXT_UPDATE => None,
        due => Some(due.parse().ok()?),
    };
    if lines.next().is_some() {
        return None;
    }
    Some(CachedList::new(location, fetched_at, next_update, list))
}

/// Build the sibling staging path for `path` with `suffix`.
pub(super) fn temporary_path(path: &Path, suffix: &str) -> PathBuf {
    path.with_extension(format!("{TEMPORARY_EXTENSION}.{suffix}"))
}

/// Generate a random hex suffix for an exclusive staging file.
fn random_temp_suffix() -> std::io::Result<String> {
    let mut random = [ZERO_BYTE; TEMP_SUFFIX_BYTES];
    getrandom::fill(&mut random)
        .map_err(|error| std::io::Error::other(format!("staging-file entropy failed: {error}")))?;
    Ok(hex::encode(random))
}

/// Return the Unix `O_NOFOLLOW` open flag, failing closed if it cannot be
/// represented as `i32`.
#[cfg(unix)]
fn no_follow_flag() -> std::io::Result<i32> {
    i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits())
        .map_err(|_| std::io::Error::other("O_NOFOLLOW flag does not fit in i32"))
}

/// Return whether an exclusive staging-file open error indicates a path
/// collision (existing file or symlink) that should retry with a fresh name.
fn is_retryable_temp_open_error(error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::AlreadyExists {
        return true;
    }
    #[cfg(unix)]
    if error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
        return true;
    }
    false
}

/// Write `bytes` to `path` atomically, owner-only on Unix.
///
/// # Errors
/// The I/O error of the write; any newly created temporary file is removed on
/// failure.
fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomically_with_suffix(path, bytes, random_temp_suffix)
}

/// Write `bytes` to `path` atomically using exclusive staging-file creation
/// (`create_new(true)` and `O_NOFOLLOW` on Unix) with bounded retries over
/// `next_suffix`.
pub(super) fn write_atomically_with_suffix<F>(
    path: &Path,
    bytes: &[u8],
    mut next_suffix: F,
) -> std::io::Result<()>
where
    F: FnMut() -> std::io::Result<String>,
{
    #[cfg(unix)]
    let no_follow = no_follow_flag()?;

    for _ in 0..MAX_TEMP_ATTEMPTS {
        let suffix = next_suffix()?;
        let temporary = temporary_path(path, &suffix);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            options.mode(FILE_MODE);
            options.custom_flags(no_follow);
        }
        #[cfg(windows)]
        {
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut file: File = match options.open(&temporary) {
            Ok(file) => file,
            Err(error) if is_retryable_temp_open_error(&error) => continue,
            Err(error) => return Err(error),
        };
        let written = (|| {
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, path)
        })();
        if written.is_err() {
            let _removed = fs::remove_file(&temporary);
        }
        return written;
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate unique temporary file",
    ))
}
