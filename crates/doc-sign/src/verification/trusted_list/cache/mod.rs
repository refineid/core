// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The EU trusted lists the trust anchors come from, fetched and kept in
//! a cache directory the shell names.
//!
//! [`super`] reads and verifies the lists and writes no file; this module
//! fetches them, stores what was fetched and hands it back. The cache is
//! one directory holding one file per list: its record as `key: value`
//! lines (`location`, `fetched-at`, `next-update`), one blank line, then
//! the list's bytes as fetched. Each file is written atomically
//! (temporary file, `fsync`, rename); on Unix the directory is `0700`
//! and the files `0600`, elsewhere the directory's inherited access
//! applies. The lists are public and every signature is verified again
//! on each read.
//!
//! On each run the cached lists are read back, every signature verified
//! again, and used as they are while none is due: the lists are fetched
//! afresh when there is no cache, a cached list no longer reads, the
//! Finnish list is missing, one is past its `NextUpdate`, the cache is
//! older than [`REFRESH_AFTER`], or the caller asks ([`Refresh::Now`]).
//! A fetch that leaves them due is not tried again for [`RETRY_AFTER`],
//! recorded in an `attempted-at` file. A national list that fails in a
//! refresh keeps its last cached copy; a list of the lists that fails
//! leaves every cached list in use and the report says how old they are.
//! With no list at all there is no anchor, and
//! [`AnchorSource::Unavailable`] says why: the software ships no root.
//!
//! The shell brings two things this module has no platform for: the
//! cache directory ([`ListCache::at`], resolved from the platform's
//! variables at the shell's edge) and the network, as the `get` closure
//! [`run_anchors`] fetches through (over the crate's HTTP transport,
//! which the shell installs) and the progress sink [`prefetching_get`]
//! counts into. Diagnostics go to the shell's log through the `report`
//! closure as [`CacheEvent`]s.

mod fetch;
mod storage;
mod types;

#[cfg(test)]
use core::time::Duration;
#[cfg(test)]
use std::sync::{Mutex, PoisonError};

use super::super::TrustAnchors;
#[cfg(test)]
use super::{CachedList, LOTL_LOCATION, ListFailure, TrustedList};
use super::{TrustedListError, TrustedLists};
use crate::uri::Uri;
use refineid_cms::x509::{DateTime, OwnedCert};

pub use fetch::prefetching_get;
pub use storage::ListCache;
pub use types::{
    AnchorSource, CacheEvent, FINNISH_TERRITORY, FinnishListGap, REFRESH_AFTER, RETRY_AFTER,
    Refresh, RunAnchors, certificate_issuing_ders, timestamping_ders,
};

#[cfg(test)]
use fetch::{PARALLEL_FETCHES, national_locations, prefetch};
#[cfg(all(test, unix))]
use storage::{DIRECTORY_MODE, FILE_MODE};
#[cfg(test)]
use storage::{
    KEY_LOCATION, KEY_SEPARATOR, LIST_EXTENSION, MAX_TEMP_ATTEMPTS, temporary_path,
    write_atomically_with_suffix,
};
#[cfg(test)]
use types::{LISTS_OF_THE_LISTS, without_lists};

use fetch::fetch_and_mark;
use types::{age, finnish_gap, read_count, without_lists as empty_anchors};

/// The anchors of a run at `now`.
///
/// The lists in `cache` are read under `signers`, every signature
/// verified again, and used as they are unless a fetch is due:
/// `refresh` is [`Refresh::Now`], there are no lists, or, unless a
/// fetch was tried within [`RETRY_AFTER`], one no longer reads, the
/// Finnish list is missing, one is past its `NextUpdate`, or the cache
/// is older than [`REFRESH_AFTER`]. A due fetch reads the lists again
/// with `get` and the cache takes the result; a list of the lists that
/// does not arrive or read leaves the cached lists in use. Under
/// [`Refresh::CacheOnly`] nothing is fetched and `get` is never
/// called. Without lists there is no anchor.
///
/// What the run carries on past is reported through `report` as
/// [`CacheEvent`]s, for the shell's log.
pub fn run_anchors(
    cache: Option<&ListCache>,
    now: DateTime,
    refresh: Refresh,
    signers: &[OwnedCert],
    get: impl FnMut(&Uri) -> Option<Vec<u8>>,
    report: &mut dyn FnMut(CacheEvent),
) -> RunAnchors {
    let records = cache.map(ListCache::load).unwrap_or_default();
    let cached = (!records.is_empty())
        .then(|| match TrustedLists::from_cache(&records, signers) {
            Ok(lists) => Some(lists),
            Err(error) => {
                report(CacheEvent::CachedListsUnreadable { error });
                None
            }
        })
        .flatten();
    let due = |lists: &TrustedLists| match refresh {
        Refresh::Now => true,
        Refresh::CacheOnly => false,
        Refresh::WhenDue => {
            let recently_tried = cache
                .and_then(ListCache::attempted_at)
                .is_some_and(|at| at <= now && age(at, now) < RETRY_AFTER);
            !recently_tried
                && (lists.is_stale(now)
                    || records.iter().any(|record| record.fetched_at() > now)
                    || age(lists.fetched_at(), now) > REFRESH_AFTER
                    || read_count(lists) != records.len()
                    || finnish_gap(lists, now).is_some())
        }
    };
    let lists = match cached {
        Some(lists) if !due(&lists) => Ok(lists),
        None if refresh == Refresh::CacheOnly => Err(TrustedListError::NotFetched),
        cached => match fetch_and_mark(cache, get, now, signers, &records, report) {
            Ok((lists, fetched)) => {
                if let Some(cache) = cache
                    && let Err(error) = cache.store(&fetched)
                {
                    report(CacheEvent::ListsNotCached {
                        error: error.kind(),
                    });
                }
                Ok(lists)
            }
            Err(error) => {
                report(CacheEvent::ListsNotFetched { error });
                cached.ok_or(error)
            }
        },
    };
    match lists {
        Ok(lists) => RunAnchors {
            anchors: TrustAnchors::from_trusted_lists_at(&lists, now),
            source: AnchorSource::Lists {
                fetched_at: lists.fetched_at(),
                stale: lists.is_stale(now),
            },
            finnish_gap: finnish_gap(&lists, now),
        },
        Err(error) => RunAnchors {
            anchors: empty_anchors(),
            source: AnchorSource::Unavailable(error),
            finnish_gap: None,
        },
    }
}

#[cfg(test)]
mod tests;
