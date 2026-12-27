// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! On-disk cache directory storage using content-addressed `.list` entries,
//! an atomic generation `manifest` with an authenticated LOTL sequence
//! high-water mark, and shared/exclusive cross-process locking.
//!
//! Security boundary: the manifest digest list detects torn writes and
//! partial-body corruption, while cross-process locks serialize commits and
//! readers. An attacker with equal local filesystem privileges can replace
//! the entire cache directory; protecting against an equal-privilege local
//! adversary is outside the cache directory's threat model.

use std::fs::File;
use std::io;
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;

use super::super::{CachedList, MAX_LIST_BYTES, TrustedLists};
use super::codec::{
    decode_manifest, decode_manifest_header, decode_record, encode_manifest, encode_record,
    list_filename,
};
use super::fetch::reconcile_national_under_lock;
use super::fs_io::{
    list_sorted_filenames_with_ext, open_and_lock, open_dir, read_entry_bounded, remove_entry,
    sync_dir, try_open_shared_lock, write_entry_atomically_with_suffix,
};
use refineid_cms::x509::{DateTime, OwnedCert};
use sha2::{Digest as _, Sha256};

/// File extension of one stored list.
pub(super) const LIST_EXTENSION: &str = "list";
/// Filename of the atomic generation manifest.
const MANIFEST_FILE: &str = "manifest";
/// Filename of the cross-process commit/reader lock.
const LOCK_FILE: &str = "cache.lock";
/// Filename holding when the lists were last fetched or tried.
const ATTEMPT_FILE: &str = "attempted-at";
/// Random bytes appended to each staging file name so writers do not collide.
const TEMP_SUFFIX_BYTES: usize = 8;
/// Zero fill byte used when initializing the random staging-suffix buffer.
const ZERO_BYTE: u8 = 0;
/// Maximum cache header overhead permitted alongside a stored list body.
const MAX_CACHE_HEADER_BYTES: usize = 4_096;
/// Maximum size of one stored `.list` file accepted on read and write.
const MAX_CACHE_FILE_BYTES: usize = MAX_LIST_BYTES + MAX_CACHE_HEADER_BYTES;
/// Maximum size of the `manifest` file (local policy bound).
const MAX_MANIFEST_BYTES: usize = 16_384;
/// Maximum size of the `attempted-at` timestamp file (local policy bound).
const MAX_ATTEMPT_FILE_BYTES: usize = 128;
/// Maximum `.list` entries permitted in one generation (local policy bound).
pub(super) const MAX_CACHE_FILES: usize = 128;

/// Result of reading the cache directory, distinguishing a genuinely empty
/// initial directory from a damaged or inconsistent cache.
#[derive(Debug)]
pub(super) enum CacheLoad {
    /// No manifest and no `.list` entries exist yet.
    Empty,
    /// A consistent generation manifest and all referenced entries loaded.
    Ready {
        /// Identifies the manifest after every referenced record has passed its digest check.
        manifest_digest: crate::digest::Sha256,
        /// Monotonic generation counter.
        generation: u64,
        /// Highest authenticated LOTL `TSLSequenceNumber` recorded.
        lotl_sequence: Option<u64>,
        /// Verified-on-disk records belonging to this generation.
        records: Vec<CachedList>,
    },
    /// The directory exists with missing, corrupt, or inconsistent entries.
    /// `generation`, `lotl_sequence`, and any digest-verified `salvaged`
    /// records preserve rollback baselines across partial cache damage.
    Damaged {
        /// Preserved generation counter, if the manifest header parsed.
        generation: Option<u64>,
        /// Preserved authenticated LOTL high-water mark, if readable.
        lotl_sequence: Option<u64>,
        /// Intact, digest-verified records salvaged from a partially damaged generation.
        salvaged: Vec<CachedList>,
    },
}

impl CacheLoad {
    /// Any authenticated LOTL high-water mark retained by the cache.
    pub(super) const fn lotl_sequence(&self) -> Option<u64> {
        match self {
            Self::Empty => None,
            Self::Ready { lotl_sequence, .. } | Self::Damaged { lotl_sequence, .. } => {
                *lotl_sequence
            }
        }
    }

    /// Last known monotonic generation counter, if readable.
    const fn generation(&self) -> u64 {
        match self {
            Self::Empty => 0,
            Self::Ready { generation, .. } => *generation,
            Self::Damaged { generation, .. } => match generation {
                Some(value) => *value,
                None => 0,
            },
        }
    }
}

/// Outcome of committing a fetched generation under the exclusive cache lock.
pub(super) enum CommitOutcome {
    /// Reconciliation succeeded. `lists` is `Some` when national-list
    /// reconciliation rebuilt the collection under the lock; `write_error` is
    /// `Some` when persistence failed after reconciliation.
    Committed {
        lists: Option<Box<TrustedLists>>,
        write_error: Option<io::ErrorKind>,
    },
    /// A concurrent or prior commit already advanced past this LOTL.
    RejectedRollback {
        /// Newer committed lists verified to satisfy `floor_sequence`, if readable.
        committed: Option<Box<TrustedLists>>,
        /// Authoritative LOTL sequence floor that caused rejection.
        floor_sequence: u64,
    },
}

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

    /// Read the active generation records, or an empty vector when the cache
    /// is empty or damaged.
    #[must_use]
    pub fn load(&self) -> Vec<CachedList> {
        match self.load_state() {
            CacheLoad::Ready { records, .. } => records,
            CacheLoad::Empty | CacheLoad::Damaged { .. } => Vec::new(),
        }
    }

    /// Read and classify the cache directory state under a shared reader lock
    /// (when the lock file exists) so concurrent cleanup cannot race a read.
    pub(super) fn load_state(&self) -> CacheLoad {
        let dir = match open_dir(&self.directory, false) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return CacheLoad::Empty,
            Err(_) => {
                return CacheLoad::Damaged {
                    generation: None,
                    lotl_sequence: None,
                    salvaged: Vec::new(),
                };
            }
        };
        let Ok(_shared_lock) = try_open_shared_lock(&dir, &self.directory, LOCK_FILE) else {
            return CacheLoad::Damaged {
                generation: None,
                lotl_sequence: None,
                salvaged: Vec::new(),
            };
        };
        self.load_state_from_dir(&dir)
    }

    /// Replace the stored lists atomically as a new generation.
    ///
    /// Refuses to overwrite a cache that already carries an authenticated LOTL
    /// sequence floor so callers cannot downgrade an authenticated cache
    /// without going through verification.
    ///
    /// # Errors
    /// Propagates I/O errors from locking, writing, renaming, or directory
    /// synchronization, `PermissionDenied` when an authenticated LOTL floor
    /// already exists, or `InvalidInput` when record bounds are exceeded.
    pub fn store(&self, records: &[CachedList]) -> io::Result<()> {
        let dir = open_dir(&self.directory, true)?;
        let _lock = open_and_lock(&dir, &self.directory, LOCK_FILE)?;
        let current = self.load_state_from_dir(&dir);
        if current.lotl_sequence().is_some() || matches!(current, CacheLoad::Damaged { .. }) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot overwrite an authenticated or damaged trusted-list cache without verification",
            ));
        }
        self.write_generation_locked(&dir, records, current.generation(), None)
    }

    /// Commit `fresh` and `records` under the exclusive cross-process lock,
    /// re-checking LOTL monotonicity and reconciling independently advancing
    /// national lists against the latest committed generation before publishing.
    ///
    /// # Errors
    /// Propagates I/O errors from locking, writing, renaming, or directory
    /// synchronization.
    pub(super) fn commit_authenticated(
        &self,
        fresh: &TrustedLists,
        records: Vec<CachedList>,
        signers: &[OwnedCert],
    ) -> io::Result<CommitOutcome> {
        let dir = open_dir(&self.directory, true)?;
        let _lock = open_and_lock(&dir, &self.directory, LOCK_FILE)?;
        let current = self.load_state_from_dir(&dir);
        let fresh_seq = fresh.list_of_the_lists().sequence_number();
        let prev_floor = current.lotl_sequence();
        let generation = current.generation();

        let (prev_records, prev_lists) = match current {
            CacheLoad::Ready { records, .. } => {
                let parsed = TrustedLists::from_cache(&records, signers)
                    .ok()
                    .filter(|lists| {
                        prev_floor.is_none_or(|floor| {
                            lists.list_of_the_lists().sequence_number() >= floor
                        })
                    });
                (records, parsed)
            }
            CacheLoad::Damaged { salvaged, .. } => (salvaged, None),
            CacheLoad::Empty => (Vec::new(), None),
        };

        if let Some(floor) = prev_floor
            && fresh_seq < floor
        {
            return Ok(CommitOutcome::RejectedRollback {
                committed: prev_lists.map(Box::new),
                floor_sequence: floor,
            });
        }

        if let Some(prev) = &prev_lists
            && fresh
                .list_of_the_lists()
                .is_rollback_of(prev.list_of_the_lists())
        {
            let floor = prev_floor
                .unwrap_or(0)
                .max(prev.list_of_the_lists().sequence_number());
            return Ok(CommitOutcome::RejectedRollback {
                committed: prev_lists.map(Box::new),
                floor_sequence: floor,
            });
        }

        // Reconcile independently advancing national lists against the latest
        // committed or salvaged intact records so neither concurrent refreshes
        // nor partial cache damage can regress an unaffected national list.
        let (rebuilt_lists, final_records) = if prev_records.is_empty() {
            (None, records)
        } else {
            reconcile_national_under_lock(
                fresh,
                records,
                prev_lists.as_ref(),
                &prev_records,
                signers,
            )
        };

        let next_floor = prev_floor.unwrap_or(0).max(fresh_seq);
        let write_error = self
            .write_generation_locked(&dir, &final_records, generation, Some(next_floor))
            .err()
            .map(|error| error.kind());
        Ok(CommitOutcome::Committed {
            lists: rebuilt_lists.map(Box::new),
            write_error,
        })
    }

    /// Whether the cache holds no manifest and no `.list` files.
    #[must_use]
    pub fn holds_no_list(&self) -> bool {
        matches!(self.load_state(), CacheLoad::Empty)
    }

    /// When a fetch was last tried into this cache, if one was and its
    /// record reads.
    pub(super) fn attempted_at(&self) -> Option<DateTime> {
        let dir = open_dir(&self.directory, false).ok()?;
        let bytes = read_entry_bounded(&dir, &self.directory, ATTEMPT_FILE, MAX_ATTEMPT_FILE_BYTES)
            .ok()??;
        core::str::from_utf8(&bytes).ok()?.trim().parse().ok()
    }

    /// Two verifiers can notice the same missing issuer before either one
    /// starts a fetch. Claim the retry interval under the cache lock and
    /// release the lock before network I/O.
    pub(super) fn claim_chain_refresh(&self, now: DateTime) -> io::Result<bool> {
        let dir = open_dir(&self.directory, false)?;
        let _lock = open_and_lock(&dir, &self.directory, LOCK_FILE)?;
        if self
            .attempted_at()
            .is_some_and(|at| super::age(at, now) < super::RETRY_AFTER)
        {
            return Ok(false);
        }
        self.mark_attempt(now)?;
        Ok(true)
    }

    /// Record that a fetch was tried at `now`.
    ///
    /// # Errors
    /// Propagates the I/O error of opening or writing the attempt file.
    pub(super) fn mark_attempt(&self, now: DateTime) -> io::Result<()> {
        let dir = open_dir(&self.directory, true)?;
        write_entry_atomically_with_suffix(
            &dir,
            &self.directory,
            ATTEMPT_FILE,
            now.to_string().as_bytes(),
            random_temp_suffix,
        )
    }

    /// Load the active generation from `dir`, reading and validating the
    /// manifest before inspecting any unrelated `.list` files so orphaned
    /// staging/previous files from an interrupted write never erase the
    /// manifest's generation or rollback floor.
    fn load_state_from_dir(&self, dir: &File) -> CacheLoad {
        let Ok(manifest_bytes) =
            read_entry_bounded(dir, &self.directory, MANIFEST_FILE, MAX_MANIFEST_BYTES)
        else {
            return CacheLoad::Damaged {
                generation: None,
                lotl_sequence: None,
                salvaged: Vec::new(),
            };
        };
        let Some(manifest_bytes) = manifest_bytes else {
            return match list_sorted_filenames_with_ext(dir, &self.directory, LIST_EXTENSION) {
                Ok(files) if files.is_empty() => CacheLoad::Empty,
                _ => CacheLoad::Damaged {
                    generation: None,
                    lotl_sequence: None,
                    salvaged: Vec::new(),
                },
            };
        };
        let Some(manifest) = decode_manifest(&manifest_bytes) else {
            let (generation, lotl_sequence) = match decode_manifest_header(&manifest_bytes) {
                Some((gen_num, seq)) => (Some(gen_num), seq),
                None => (None, None),
            };
            return CacheLoad::Damaged {
                generation,
                lotl_sequence,
                salvaged: Vec::new(),
            };
        };

        let mut records = Vec::with_capacity(manifest.entries.len());
        let mut damaged = false;
        for digest in &manifest.entries {
            let name = list_filename(digest);
            let Ok(Some(bytes)) =
                read_entry_bounded(dir, &self.directory, &name, MAX_CACHE_FILE_BYTES)
            else {
                damaged = true;
                continue;
            };
            if hex::encode(Sha256::digest(&bytes)) != *digest {
                damaged = true;
                continue;
            }
            let Some(record) = decode_record(&bytes) else {
                damaged = true;
                continue;
            };
            records.push(record);
        }
        if damaged {
            return CacheLoad::Damaged {
                generation: Some(manifest.generation),
                lotl_sequence: manifest.lotl_sequence,
                salvaged: records,
            };
        }
        CacheLoad::Ready {
            manifest_digest: crate::digest::Sha256::of(&manifest_bytes),
            generation: manifest.generation,
            lotl_sequence: manifest.lotl_sequence,
            records,
        }
    }

    fn write_generation_locked(
        &self,
        dir: &File,
        records: &[CachedList],
        previous_generation: u64,
        lotl_sequence: Option<u64>,
    ) -> io::Result<()> {
        if records.len() > MAX_CACHE_FILES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many trusted-list records for cache generation",
            ));
        }
        let mut entries = Vec::with_capacity(records.len());
        let mut keep_names = Vec::with_capacity(records.len());
        for record in records {
            let encoded = encode_record(record);
            if encoded.len() > MAX_CACHE_FILE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "encoded trusted-list record exceeds cache file bound",
                ));
            }
            let digest = hex::encode(Sha256::digest(&encoded));
            let name = list_filename(&digest);
            if !entries.contains(&digest) {
                write_entry_atomically_with_suffix(
                    dir,
                    &self.directory,
                    &name,
                    &encoded,
                    random_temp_suffix,
                )?;
                entries.push(digest);
                keep_names.push(name);
            }
        }
        entries.sort();
        let next_generation = previous_generation.checked_add(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "cache generation overflow")
        })?;
        let manifest_bytes = encode_manifest(next_generation, lotl_sequence, &entries);
        if manifest_bytes.len() > MAX_MANIFEST_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "encoded cache manifest exceeds size bound",
            ));
        }
        write_entry_atomically_with_suffix(
            dir,
            &self.directory,
            MANIFEST_FILE,
            &manifest_bytes,
            random_temp_suffix,
        )?;
        sync_dir(dir)?;

        let existing = list_sorted_filenames_with_ext(dir, &self.directory, LIST_EXTENSION)?;
        for name in existing {
            if !keep_names.contains(&name) {
                remove_entry(dir, &self.directory, &name)?;
            }
        }
        sync_dir(dir)
    }
}

/// Write `bytes` to `path` atomically using exclusive staging-file creation.
#[cfg(test)]
pub(super) fn write_atomically_with_suffix<F>(
    path: &Path,
    bytes: &[u8],
    next_suffix: F,
) -> io::Result<()>
where
    F: FnMut() -> io::Result<String>,
{
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid cache filename"))?;
    let dir = open_dir(parent, false)?;
    write_entry_atomically_with_suffix(&dir, parent, name, bytes, next_suffix)
}

fn random_temp_suffix() -> io::Result<String> {
    let mut random = [ZERO_BYTE; TEMP_SUFFIX_BYTES];
    getrandom::fill(&mut random)
        .map_err(|error| io::Error::other(format!("staging-file entropy failed: {error}")))?;
    Ok(hex::encode(random))
}
